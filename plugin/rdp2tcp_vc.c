/**
 * @file rdp2tcp_vc.c
 * static virtual channel plugin for the microsoft RDP client (mstsc.exe)
 */
/*
 * This file is part of rdp2tcp
 *
 * Copyright (C) 2010-2011, Nicolas Collignon
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * rdp2tcp's server side opens a *static* virtual channel
 * (WTSVirtualChannelOpen, see server/channel.c), so the client side is the
 * legacy VirtualChannelEntry plugin ABI rather than a dynamic (IWTSPlugin)
 * one. mstsc loads this DLL from
 *
 *   HKCU\Software\Microsoft\Terminal Server Client\Default\AddIns\rdp2tcp
 *       Name = <full path to rdp2tcp_vc.dll>
 *
 * The plugin itself holds no rdp2tcp protocol knowledge. It does exactly
 * what FreeRDP's own rdp2tcp channel does: spawn rdp2tcp.exe as a child
 * with anonymous pipes on its stdin/stdout, and shuttle bytes between those
 * pipes and the virtual channel. That keeps one implementation of the
 * tunnelling logic (the client exe) shared by both RDP clients.
 *
 * Framing, which client/w32chan.c depends on:
 *   channel -> child : [UINT32 host-order totalLength][ channel payload ]
 *                      the length is written once, on CHANNEL_FLAG_FIRST
 *   child -> channel : whatever the child writes, verbatim
 */

#include <windows.h>
#include <cchannel.h>
#include <stdio.h>
#include <string.h>

#define R2T_CHANNEL_NAME "rdp2tcp"
#define R2T_HELPER_EXE   "rdp2tcp.exe"
#define R2T_IO_SIZE      (16*1024)

static struct {
	CHANNEL_ENTRY_POINTS ep;
	LPVOID initHandle;
	DWORD  openHandle;

	HANDLE child_stdin_w;  /**< channel -> child */
	HANDLE child_stdout_r; /**< child -> channel */
	PROCESS_INFORMATION pi;

	HANDLE copy_thread;
	HANDLE heartbeat_thread;
	HANDLE write_complete;

	volatile LONG running;

	/* traffic counters, reset per session, for the heartbeat below --
	 * added to see, without editing code again, which direction of a
	 * live session goes quiet: mstsc failing to deliver
	 * CHANNEL_EVENT_DATA_RECEIVED reads as rx stalling while tx keeps
	 * moving; a copy_thread stuck in ReadFile on the child's stdout reads
	 * as tx stalling while rx keeps moving. */
	volatile LONG rx_events, rx_bytes, tx_events, tx_bytes;
} vc;

#define R2T_ADDIN_KEY \
	"Software\\Microsoft\\Terminal Server Client\\Default\\AddIns\\rdp2tcp"

/**
 * the optional LogFile value under our AddIns key. Resolved once and
 * cached: every vclog() call and the helper's own stderr redirection share
 * this path, so there is exactly one registry read per session.
 *
 * @return the path, or NULL if no LogFile is configured
 */
static const char *plugin_log_path(void)
{
	static char path[MAX_PATH];
	static int resolved = 0;
	HKEY key;
	DWORD len, type;
	LONG rc;

	/* Not thread-safe by construction, deliberately: the one call that
	 * actually does the resolving is the first vclog() in start_helper(),
	 * which VirtualChannelEntry()'s init_event() calls synchronously on
	 * mstsc's own thread, strictly before copy_thread or heartbeat_thread
	 * -- the only other callers -- are created. An interlocked flag here
	 * would only dress up that ordering guarantee as something it isn't:
	 * flipping "resolved" before path[] is actually populated is its own,
	 * separate race if this were ever genuinely concurrent. */
	if (!resolved) {
		resolved = 1;
		path[0] = 0;
		rc = RegOpenKeyExA(HKEY_CURRENT_USER, R2T_ADDIN_KEY, 0, KEY_READ, &key);
		if (rc == ERROR_SUCCESS) {
			len = sizeof(path);
			rc = RegQueryValueExA(key, "LogFile", NULL, &type, (LPBYTE)path, &len);
			RegCloseKey(key);
			if ((rc != ERROR_SUCCESS) || (type != REG_SZ))
				path[0] = 0;
			else
				path[sizeof(path)-1] = 0;
		}
	}

	return path[0] ? path : NULL;
}

/**
 * diagnostics. mstsc gives the plugin no console, and this runs in a
 * sandboxed environment where OutputDebugString capture (DebugView or
 * dbgviewcli, with or without elevation) could not even initialize -- so
 * this writes to the same LogFile the helper's stderr uses instead of
 * relying on a capture driver at all. OutputDebugString is still emitted
 * too; it costs nothing and helps on a host where it does work.
 */
__attribute__((format(printf,1,2)))
static void vclog(const char *fmt, ...)
{
	char buf[512], line[600];
	va_list ap;
	const char *path;
	SYSTEMTIME t;
	HANDLE h;
	DWORD w, n;

	va_start(ap, fmt);
	_vsnprintf(buf, sizeof(buf)-1, fmt, ap);
	buf[sizeof(buf)-1] = 0;
	va_end(ap);

	OutputDebugStringA("[rdp2tcp] ");
	OutputDebugStringA(buf);
	OutputDebugStringA("\n");

	path = plugin_log_path();
	if (!path)
		return;

	h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ|FILE_SHARE_WRITE,
						  NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	if (h == INVALID_HANDLE_VALUE)
		return;

	GetLocalTime(&t);
	n = (DWORD) _snprintf(line, sizeof(line)-2,
								 "%02u:%02u:%02u.%03u [plugin] %s",
								 t.wHour, t.wMinute, t.wSecond, t.wMilliseconds, buf);
	if ((int)n < 0)
		n = sizeof(line) - 3;
	line[n++] = '\r';
	line[n++] = '\n';

	WriteFile(h, line, n, &w, NULL);
	CloseHandle(h);
}

/**
 * work out which rdp2tcp.exe to run: $RDP2TCP_EXE if set, else the one
 * sitting next to this DLL
 */
static int helper_cmdline(char *out, unsigned int outsz)
{
	char dll[MAX_PATH], *sep;
	HMODULE self = NULL;
	DWORD n;

	/* quoted: CreateProcess() would otherwise try C:\Program.exe first for
	 * a path under C:\Program Files */
	n = GetEnvironmentVariableA("RDP2TCP_EXE", out+1, outsz-2);
	if (n && (n < outsz-2)) {
		if (out[1] == '"') {
			memmove(out, out+1, n+1);
		} else {
			out[0] = '"';
			out[n+1] = '"';
			out[n+2] = 0;
		}
		vclog("helper from RDP2TCP_EXE: %s", out);
		return 0;
	}

	if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
									|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
									(LPCSTR)(void *)&helper_cmdline, &self))
		return -1;

	n = GetModuleFileNameA(self, dll, sizeof(dll));
	if (!n || (n >= sizeof(dll)))
		return -1;

	sep = strrchr(dll, '\\');
	if (!sep)
		return -1;
	*(sep+1) = 0;

	if (_snprintf(out, outsz, "\"%s%s\"", dll, R2T_HELPER_EXE) < 0)
		return -1;

	vclog("helper next to the DLL: %s", out);

	return 0;
}

/**
 * where to send the helper's stderr. mstsc gives it no console, so by
 * default it goes to NUL; the LogFile from plugin_log_path(), if any,
 * points it at a file instead and turns the helper's debug output on --
 * landing in the same file the plugin's own vclog() writes to.
 *
 * @return an inheritable handle, INVALID_HANDLE_VALUE if none could be made
 */
static HANDLE helper_stderr(SECURITY_ATTRIBUTES *sa)
{
	const char *path = plugin_log_path();
	HANDLE h;

	if (path) {
		h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ|FILE_SHARE_WRITE,
							 sa, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
		if (h != INVALID_HANDLE_VALUE) {
			/* the child inherits our environment; these are read by
			 * print_init() in the helper (DEBUG only has effect in a -DDEBUG
			 * build, and is harmless otherwise) */
			SetEnvironmentVariableA("DEBUG", "1");
			vclog("helper stderr -> %s", path);
			return h;
		}
		vclog("cannot open LogFile %s (%lu), falling back to NUL",
				path, GetLastError());
	}

	return CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_READ|FILE_SHARE_WRITE,
							  sa, OPEN_EXISTING, 0, NULL);
}

/** pump the child's stdout into the virtual channel */
static DWORD WINAPI copy_thread(LPVOID unused)
{
	DWORD r;
	char *buf;
	UINT rc;

	(void) unused;

	while (vc.running) {

		/* pVirtualChannelWrite is asynchronous: the buffer has to stay put
		 * until CHANNEL_EVENT_WRITE_COMPLETE hands it back as pUserData */
		buf = (char *) malloc(R2T_IO_SIZE);
		if (!buf) {
			vclog("out of memory in the copy thread");
			break;
		}

		if (!ReadFile(vc.child_stdout_r, buf, R2T_IO_SIZE, &r, NULL) || !r) {
			free(buf);
			vclog("child stdout closed (%lu)", GetLastError());
			break;
		}

		ResetEvent(vc.write_complete);

		rc = vc.ep.pVirtualChannelWrite(vc.openHandle, buf, r, buf);
		if (rc != CHANNEL_RC_OK) {
			free(buf);
			vclog("pVirtualChannelWrite failed: %u", rc);
			break;
		}

		InterlockedIncrement(&vc.tx_events);
		InterlockedExchangeAdd(&vc.tx_bytes, (LONG)r);

		/* one write in flight at a time keeps ordering and bounds memory */
		WaitForSingleObject(vc.write_complete, INFINITE);
	}

	return 0;
}

/** spawn rdp2tcp.exe with pipes on its stdin/stdout */
static int start_helper(void)
{
	SECURITY_ATTRIBUTES sa;
	STARTUPINFOA si;
	HANDLE in_r = NULL, out_w = NULL, nul;
	char cmdline[MAX_PATH+64];

	vc.rx_events = vc.rx_bytes = vc.tx_events = vc.tx_bytes = 0;

	if (helper_cmdline(cmdline, sizeof(cmdline))) {
		vclog("cannot locate " R2T_HELPER_EXE);
		return -1;
	}

	sa.nLength = sizeof(sa);
	sa.bInheritHandle = TRUE;
	sa.lpSecurityDescriptor = NULL;

	if (!CreatePipe(&vc.child_stdout_r, &out_w, &sa, 0)) {
		vclog("stdout CreatePipe failed: %lu", GetLastError());
		return -1;
	}
	SetHandleInformation(vc.child_stdout_r, HANDLE_FLAG_INHERIT, 0);

	if (!CreatePipe(&in_r, &vc.child_stdin_w, &sa, 0)) {
		vclog("stdin CreatePipe failed: %lu", GetLastError());
		/* out_w is a local, never stored in vc -- nothing else will ever
		 * close it. vc.child_stdout_r IS stored, so the caller's
		 * stop_helper() fallback (start_helper() { stop_helper(); return; })
		 * closes that one; closing it here too would be a double-close. */
		CloseHandle(out_w);
		return -1;
	}
	SetHandleInformation(vc.child_stdin_w, HANDLE_FLAG_INHERIT, 0);

	/* STARTF_USESTDHANDLES wants three real handles, and mstsc has no
	 * console to inherit one from: NUL, or the LogFile if configured */
	nul = helper_stderr(&sa);

	memset(&si, 0, sizeof(si));
	si.cb = sizeof(si);
	si.dwFlags = STARTF_USESTDHANDLES;
	si.hStdInput  = in_r;
	si.hStdOutput = out_w;
	si.hStdError  = nul;

	/* CREATE_NO_WINDOW: rdp2tcp.exe is a console program and mstsc is not,
	 * so without this the operator gets a stray console window */
	if (!CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, CREATE_NO_WINDOW,
							  NULL, NULL, &si, &vc.pi)) {
		vclog("CreateProcess(%s) failed: %lu", cmdline, GetLastError());
		CloseHandle(in_r);
		CloseHandle(out_w);
		if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
		return -1;
	}

	/* the child owns its ends now */
	CloseHandle(in_r);
	CloseHandle(out_w);
	if (nul != INVALID_HANDLE_VALUE)
		CloseHandle(nul);

	vclog("started %s (pid %lu)", cmdline, vc.pi.dwProcessId);

	return 0;
}

static void stop_helper(void)
{
	int copy_thread_done = 1;

	InterlockedExchange(&vc.running, 0);

	/* Release the copy thread. It is either blocked in ReadFile or waiting
	 * for a write to complete. Closing the handle is NOT enough for the
	 * first case -- a synchronous ReadFile already in progress is not
	 * reliably aborted by CloseHandle, and the thread would hang forever --
	 * so cancel the pending I/O explicitly first, then wake the waiter. */
	if (vc.child_stdout_r)
		CancelIoEx(vc.child_stdout_r, NULL);

	if (vc.write_complete)
		SetEvent(vc.write_complete);

	if (vc.copy_thread) {
		copy_thread_done =
			(WaitForSingleObject(vc.copy_thread, 2000) == WAIT_OBJECT_0);
		if (!copy_thread_done)
			vclog("copy thread did not stop");
		CloseHandle(vc.copy_thread);
		vc.copy_thread = NULL;
	}

	/* running is already 0: the heartbeat's own Sleep(3000)-bounded loop
	 * notices and exits on its own within one tick */
	if (vc.heartbeat_thread) {
		WaitForSingleObject(vc.heartbeat_thread, 4000);
		CloseHandle(vc.heartbeat_thread);
		vc.heartbeat_thread = NULL;
	}

	vclog("session totals: rx=%ld events/%ldB, tx=%ld events/%ldB",
			vc.rx_events, vc.rx_bytes, vc.tx_events, vc.tx_bytes);

	/* Only close the pipe the copy thread reads from once it has actually
	 * confirmed exit. If the 2s wait above timed out, the thread's own
	 * comment already admits CancelIoEx() cannot be trusted to have freed
	 * it -- closing (or worse, some future caller reusing) this handle out
	 * from under a still-running ReadFile() is worse than leaking it, and
	 * this runs at disconnect/unload, not in any hot path. */
	if (vc.child_stdout_r && copy_thread_done) {
		CloseHandle(vc.child_stdout_r);
		vc.child_stdout_r = NULL;
	}

	/* closing its stdin is what tells rdp2tcp.exe to exit -- safe
	 * regardless of copy_thread's state, since that thread never touches
	 * child_stdin_w */
	if (vc.child_stdin_w) {
		CloseHandle(vc.child_stdin_w);
		vc.child_stdin_w = NULL;
	}

	if (vc.pi.hProcess) {
		if (WaitForSingleObject(vc.pi.hProcess, 3000) != WAIT_OBJECT_0) {
			vclog("helper did not exit, terminating it");
			TerminateProcess(vc.pi.hProcess, 1);
		}
		CloseHandle(vc.pi.hProcess);
		CloseHandle(vc.pi.hThread);
		memset(&vc.pi, 0, sizeof(vc.pi));
	}

	if (vc.write_complete) {
		CloseHandle(vc.write_complete);
		vc.write_complete = NULL;
	}

	vclog("helper stopped");
}

/** virtual channel -> child stdin */
static void data_received(LPVOID pData, UINT32 dataLength,
								  UINT32 totalLength, UINT32 dataFlags)
{
	DWORD w;

	if (dataFlags & (CHANNEL_FLAG_SUSPEND | CHANNEL_FLAG_RESUME))
		return;

	if (!vc.child_stdin_w)
		return;

	/* the RDP stack splits large messages into CHANNEL_CHUNK_LENGTH pieces;
	 * the child wants the total once, up front */
	if (dataFlags & CHANNEL_FLAG_FIRST) {
		if (!WriteFile(vc.child_stdin_w, &totalLength, sizeof(totalLength),
							&w, NULL)) {
			vclog("failed writing the length prefix: %lu", GetLastError());
			return;
		}
	}

	if (!WriteFile(vc.child_stdin_w, pData, dataLength, &w, NULL)) {
		vclog("failed writing channel data: %lu", GetLastError());
		return;
	}

	InterlockedIncrement(&vc.rx_events);
	InterlockedExchangeAdd(&vc.rx_bytes, (LONG)dataLength);
}

/** every 3s while a session runs: prove which direction, if any, stalled */
static DWORD WINAPI heartbeat_thread_proc(LPVOID unused)
{
	(void) unused;

	while (vc.running) {
		Sleep(3000);
		if (!vc.running)
			break;
		vclog("heartbeat rx=%ld/%ldB tx=%ld/%ldB",
				vc.rx_events, vc.rx_bytes, vc.tx_events, vc.tx_bytes);
	}

	return 0;
}

static VOID VCAPITYPE open_event(DWORD openHandle, UINT event, LPVOID pData,
											UINT32 dataLength, UINT32 totalLength,
											UINT32 dataFlags)
{
	(void) openHandle;

	switch (event) {

		case CHANNEL_EVENT_DATA_RECEIVED:
			data_received(pData, dataLength, totalLength, dataFlags);
			break;

		case CHANNEL_EVENT_WRITE_COMPLETE:
		case CHANNEL_EVENT_WRITE_CANCELLED:
			/* pData is the pUserData handed to pVirtualChannelWrite */
			free(pData);
			SetEvent(vc.write_complete);
			break;
	}
}

static VOID VCAPITYPE init_event(LPVOID pInitHandle, UINT event,
											LPVOID pData, UINT dataLength)
{
	UINT rc;

	(void) pData;
	(void) dataLength;

	switch (event) {

		case CHANNEL_EVENT_CONNECTED:
			rc = vc.ep.pVirtualChannelOpen(pInitHandle, &vc.openHandle,
													 R2T_CHANNEL_NAME, open_event);
			if (rc != CHANNEL_RC_OK) {
				vclog("pVirtualChannelOpen failed: %u", rc);
				return;
			}

			vc.write_complete = CreateEvent(NULL, TRUE, FALSE, NULL);
			if (!vc.write_complete) {
				vclog("CreateEvent failed: %lu", GetLastError());
				return;
			}

			InterlockedExchange(&vc.running, 1);

			if (start_helper()) {
				stop_helper();
				return;
			}

			vc.copy_thread = CreateThread(NULL, 0, copy_thread, NULL, 0, NULL);
			if (!vc.copy_thread) {
				vclog("CreateThread failed: %lu", GetLastError());
				stop_helper();
				break;
			}

			vc.heartbeat_thread =
				CreateThread(NULL, 0, heartbeat_thread_proc, NULL, 0, NULL);
			break;

		case CHANNEL_EVENT_DISCONNECTED:
		case CHANNEL_EVENT_TERMINATED:
			stop_helper();
			if (vc.openHandle) {
				vc.ep.pVirtualChannelClose(vc.openHandle);
				vc.openHandle = 0;
			}
			break;
	}
}

/**
 * mstsc entry point, looked up by name in the registered DLL
 */
VCEXPORT WINBOOL VCAPITYPE VirtualChannelEntry(PCHANNEL_ENTRY_POINTS pEntryPoints)
{
	CHANNEL_DEF cd;
	UINT rc;

	if (!pEntryPoints || (pEntryPoints->cbSize < sizeof(vc.ep)))
		return FALSE;

	memcpy(&vc.ep, pEntryPoints, sizeof(vc.ep));

	memset(&cd, 0, sizeof(cd));
	/* "rdp2tcp" is exactly CHANNEL_NAME_LEN, so name[] holds it plus the
	 * terminator with nothing to spare -- copy the NUL explicitly */
	memcpy(cd.name, R2T_CHANNEL_NAME, sizeof(R2T_CHANNEL_NAME));
	cd.options = CHANNEL_OPTION_INITIALIZED | CHANNEL_OPTION_ENCRYPT_RDP;

	rc = vc.ep.pVirtualChannelInit(&vc.initHandle, &cd, 1,
											 VIRTUAL_CHANNEL_VERSION_WIN2000,
											 init_event);
	if (rc != CHANNEL_RC_OK) {
		vclog("pVirtualChannelInit failed: %u", rc);
		return FALSE;
	}

	vclog("channel \"" R2T_CHANNEL_NAME "\" registered");

	return TRUE;
}
