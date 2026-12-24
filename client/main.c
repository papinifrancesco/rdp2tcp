/**
 * @file main.c
 * main loop
 * @mainpage rdp2tcp
 * @section sec_ts TS virtual channel
 * @li channel.c
 * @section sec_tun rdp2tcp tunnels
 * @li tunnel.c
 * @li commands.c
 * @li socks5.c
 * @li controller.c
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
#include "r2tcli.h"
#include "w32chan.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#ifndef _WIN32
#include <signal.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#endif

/**
 * default rdp2tcp controller TCP port
 */
#define R2T_PORT   8477

extern struct list_head all_sockets;
static volatile int killme = 0;
#ifdef _WIN32
/** signalled by handle_console_ctrl(), on its own OS thread -- see there */
static HANDLE shutdown_evt = NULL;
#endif

void bye(void)
{
	netsock_t *ns, *bak;

	list_for_each_safe(ns, bak, &all_sockets)
		netsock_close(ns);

	channel_kill();
	net_exit();
	exit(0);
}

#ifndef _WIN32
/**
 * only raise a flag: the signal may interrupt malloc() or an update of
 * all_sockets, so the main loop has to do the teardown itself
 */
static void handle_cleanup(int sig)
{
	(void) sig;
	killme = 1;
}

static void setup_signals(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sigemptyset(&sa.sa_mask);

	// no SA_RESTART: a blocking write on the channel must give up
	sa.sa_handler = handle_cleanup;
	sigaction(SIGUSR1, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);

	/* raised by any tunnel client that hangs up while we write to it, not
	 * just by the channel pipe: rely on EPIPE, which tells which one it was */
	sa.sa_handler = SIG_IGN;
	sigaction(SIGPIPE, &sa, NULL);
}
#else
/**
 * windows has no SIGINT: the console control handler is the equivalent, and
 * SIGPIPE has no analogue either -- a dead channel pipe surfaces as a failed
 * read or write, which channel_read_event() already reports.
 *
 * Unlike a POSIX signal handler, this runs on a real, separate OS thread
 * that Windows creates specifically to call it -- calling bye() here
 * directly would free buffers and delete critical sections concurrently
 * with whatever the main thread happens to be doing at that exact moment
 * (inside w32chan_read(), mid-iteration over all_sockets, anywhere).
 * Setting a flag and signalling an event the main loop already waits on
 * instead defers the actual teardown to that same main thread, at a point
 * it's expecting to check for it.
 */
static BOOL WINAPI handle_console_ctrl(DWORD type)
{
	switch (type) {
		case CTRL_C_EVENT:
		case CTRL_BREAK_EVENT:
		case CTRL_CLOSE_EVENT:
		case CTRL_LOGOFF_EVENT:
		case CTRL_SHUTDOWN_EVENT:
			killme = 1;
			/* wakes mainloop() at once rather than when its wait times out */
			if (shutdown_evt)
				SetEvent(shutdown_evt);
			return TRUE;
	}

	return FALSE;
}
#endif

static void setup(int argc, char **argv)
{
	const char *host;
	int port;

	print_init();

	if (argc > 3)
		exit(0);

	if (argc == 3) {
		port = atoi(argv[2]);
		if ((port <= 0) || (port > 0xffff)) {
			error("invalid controller port %i", port);
			exit(0);
		}
		host = argv[1];
	} else if (argc == 2) {
		port = R2T_PORT;
		host = argv[1];
	} else {
		port = R2T_PORT;
		host = "127.0.0.1";
	}

	/* no-op on POSIX, WSAStartup() on windows -- must precede any socket */
	net_init();

	if (controller_start(host, port))
		exit(0);

	/* on Windows this can fail (stdin/stdout aren't real pipes, or the
	 * reader/writer threads don't start) -- matches controller_start()
	 * above rather than proceeding into mainloop() with the channel
	 * buffers never initialized */
	if (channel_init())
		exit(0);
}

/**
 * react to a virtual channel connect/disconnect
 * @param[in,out] last_state previously observed channel state
 * @return the current channel state
 */
static int sync_channel_state(int *last_state)
{
	int state;

	state = channel_is_connected();

	if (state != *last_state) {

		if (!state) // connected --> disconnected
			tunnels_kill_clients();
		else // disconnected --> connected
			tunnels_restart();

		*last_state = state;
	}

	return state;
}

/**
 * dispatch a ready network socket
 * @param[in] ns the socket
 * @param[in] can_read 1 if the socket is readable
 * @param[in] can_write 1 if the socket is writable
 * @return -1 if the socket must be closed
 */
static int netsock_dispatch(netsock_t *ns, int can_read, int can_write)
{
	int ret = 0;

	if (netsock_is_server(ns)) {

		if (can_read) {
			if (ns->type == NETSOCK_TUNSRV)
				tunnel_accept_event(ns);
			else if (ns->type == NETSOCK_S5SRV)
				socks5_accept_event(ns);
			else
				controller_accept_event(ns);
		}

		return 0;
	}

	if (can_write)
		ret = tunnel_write_event(ns);

	if ((ret >= 0) && can_read) {

		if (ns->type == NETSOCK_S5CLI)
			ret = socks5_read_event(ns);
		else if (ns->type == NETSOCK_CTRLCLI)
			ret = controller_read_event(ns);
		else
			ret = channel_forward_recv(ns);
	}

	return ret;
}

#ifdef _WIN32

/**
 * build the winsock event filter matching what the main loop wants to know
 * about a socket. Not static: netsock.c calls this directly at creation
 * time (see its comment) to arm a new socket's real, full filter
 * immediately and synchronously, rather than leaving it at whatever
 * common/nethelper.c's creation path armed until this same computation
 * runs again on the main loop's next pass.
 */
long netsock_evt_mask(netsock_t *ns)
{
	long mask = FD_CLOSE;

	if (netsock_want_read(ns))
		mask |= FD_READ | FD_ACCEPT;

	if (netsock_want_write(ns))
		mask |= FD_WRITE | FD_CONNECT;

	return mask;
}

/**
 * windows main loop
 *
 * Structurally the same as the server's (see server/events.c): everything
 * waitable is a HANDLE and WaitForMultipleObjects() replaces select().
 * Sockets contribute the WSAEVENT that common/nethelper.c already keeps in
 * sock_t; the virtual channel contributes the two events signalled by the
 * pipe bridge threads in w32chan.c.
 */
static void mainloop(void)
{
	HANDLE handles[MAXIMUM_WAIT_OBJECTS];
	netsock_t *ns, *bak;
	WSANETWORKEVENTS nev;
	DWORD ret;
	unsigned int n;
	long mask;
	char host[NETADDRSTR_MAXSIZE];
	int last_state, state, rd, wr, warned = 0;

	last_state = 0;

	while (!killme) {

		state = sync_channel_state(&last_state);

		n = 0;
		handles[n++] = channel_read_evt();

		if (shutdown_evt)
			handles[n++] = shutdown_evt;

		if (state && channel_want_write())
			handles[n++] = channel_write_evt();

		list_for_each(ns, &all_sockets) {

			assert(valid_netsock(ns));

			if ((ns->state == NETSTATE_CANCELLED) || netsock_is_sockless(ns))
				continue;

			if (n >= MAXIMUM_WAIT_OBJECTS) {
				if (!warned) {
					warned = 1;
					error("more than %i concurrent sockets, some will stall",
							MAXIMUM_WAIT_OBJECTS);
				}
				break;
			}

			/* Re-arming resets the event and clears the pending event
			 * record, which would drop a one-shot FD_CLOSE or FD_CONNECT
			 * that arrived since the last pass (FD_READ would be
			 * re-signalled, those two would not). So only re-arm when the
			 * filter actually changed -- the association itself survives
			 * WSAEnumNetworkEvents(). This mirrors net_update_watch(). */
			mask = netsock_evt_mask(ns);
			if (mask != ns->sock.evt_mask) {
				WSAEventSelect(ns->sock.fd, ns->sock.evt, mask);
				ns->sock.evt_mask = mask;
			}

			handles[n++] = (HANDLE) ns->sock.evt;
		}

		// a channel ping timeout can only be noticed if this gives up
		ret = WaitForMultipleObjects(n, handles, FALSE, 1000);

		if (ret == WAIT_FAILED) {
			error("WaitForMultipleObjects error (%s)",
					net_syserror(GetLastError()));
			break;
		}

		if (ret == WAIT_TIMEOUT) {
			channel_idle();
			continue;
		}

		if (state && channel_want_write() && w32chan_can_write())
			channel_write_event();

		/* the read event stays signalled while the bridge holds buffered
		 * bytes, so one read per pass is enough -- we are woken again
		 * immediately if more remain */
		if (WaitForSingleObject(channel_read_evt(), 0) == WAIT_OBJECT_0) {
			if (channel_read_event() < 0)
				break;
		} else {
			channel_idle();
		}

		list_for_each_safe(ns, bak, &all_sockets) {

			assert(valid_netsock(ns));

			if (ns->state == NETSTATE_CANCELLED) {
				debug(0, "closing cancelled connection");
				netsock_close(ns);
				continue;
			}

			if (netsock_is_sockless(ns))
				continue;

			if (WSAEnumNetworkEvents(ns->sock.fd, ns->sock.evt, &nev))
				continue;

			/* FD_CLOSE fires exactly once. If it lands while the socket is
			 * not yet allowed to read (a tunnel still CONNECTING, waiting
			 * for the server's answer) and we consumed it here, nothing
			 * would ever re-signal the EOF and the tunnel would leak with
			 * its remote end alive. So remember it, and keep the socket
			 * readable until recv() reports the close itself -- which is
			 * the level-triggered behaviour select() gives the POSIX build
			 * for free. Reading is gated on netsock_want_read() for the
			 * same reason: select() never polled a CONNECTING socket, so
			 * data must not be forwarded before the tunnel is up. */
			if (nev.lNetworkEvents & FD_CLOSE)
				ns->peer_closed = 1;

			/* FD_CONNECT firing only means the attempt finished, not that
			 * it succeeded -- WSAEnumNetworkEvents() carries the real
			 * outcome in iErrorCode[FD_CONNECT_BIT]. Nothing downstream
			 * checks it: tunnel_write_event() unconditionally marks the
			 * socket CONNECTED on any FD_WRITE|FD_CONNECT, then calls
			 * netsock_write(ns,NULL,0), which -- with nothing queued yet
			 * to send -- returns success without ever calling send() or
			 * looking at the connection's real state. A refused connect
			 * (exactly what a throttled local proxy produces) was marked
			 * falsely "connected" and simply sat there forever: no more
			 * events would ever fire for it, nothing would ever discover
			 * it was dead, and the server's matching tunnel_t leaked
			 * right alongside it. Handle the failure here, where the
			 * error code is actually available, instead of downstream
			 * where it no longer is. */
			if ((nev.lNetworkEvents & FD_CONNECT) && nev.iErrorCode[FD_CONNECT_BIT]) {
				error("failed to connect to %s (%s)",
						netaddr_print(&ns->addr, host),
						net_syserror(nev.iErrorCode[FD_CONNECT_BIT]));
				netsock_close(ns);
				continue;
			}

			rd = ((nev.lNetworkEvents & (FD_READ|FD_ACCEPT)) || ns->peer_closed)
				  && netsock_want_read(ns);
			wr = (nev.lNetworkEvents & (FD_WRITE|FD_CONNECT)) != 0;

			if ((rd || wr) && (netsock_dispatch(ns, rd, wr) < 0))
				netsock_close(ns);
		}
	}
}

#else

/**
 * POSIX main loop
 */
static void mainloop(void)
{
	int ret, fd, max_fd, last_state, state;
	netsock_t *ns, *bak;
	fd_set rfd, wfd, *pwfd;
	struct timeval tv;

	last_state = 0;

	while (!killme) {

		FD_ZERO(&rfd);
		FD_SET(RDP_FD_IN, &rfd);
		max_fd = RDP_FD_IN;

		FD_ZERO(&wfd);
		pwfd = NULL;

		state = sync_channel_state(&last_state);

		if (state) {
			// channel is connected
			if (channel_want_write()) {
				FD_SET(RDP_FD_OUT, &wfd);
				max_fd = RDP_FD_OUT;
				pwfd = &wfd;
			}
		}

		// also bounds the delay to notice killme if select() was not interrupted
		tv.tv_sec  = 1;
		tv.tv_usec = 0;

		list_for_each(ns, &all_sockets) {

			assert(valid_netsock(ns));

			if (ns->state != NETSTATE_CANCELLED) {
				fd = ns->sock;

				if (netsock_want_read(ns)) {
					FD_SET(fd, &rfd);
					if (fd > max_fd) max_fd = fd;
				}

				if (netsock_want_write(ns)) {
					FD_SET(fd, &wfd);
					pwfd = &wfd;
					if (fd > max_fd) max_fd = fd;
				}
			}
		}

		ret = select(max_fd+1, &rfd, pwfd, NULL, &tv);
		if (ret == -1) {
			if (errno == EINTR)
				continue;
			error("select error (%s)", strerror(errno));
			break;
		}

		if (ret == 0) {
			// channel ping timeout
			channel_idle();
			continue;
		}

		if (FD_ISSET(RDP_FD_OUT, &wfd))
			channel_write_event();

		if (FD_ISSET(RDP_FD_IN, &rfd)) {
			if (channel_read_event() < 0)
				break;
		} else {
			channel_idle();
		}

		list_for_each_safe(ns, bak, &all_sockets) {

			assert(valid_netsock(ns));

			if (ns->state == NETSTATE_CANCELLED) {
				debug(0, "closing cancelled connection");
				netsock_close(ns);
				continue;
			}

			if (netsock_is_sockless(ns))
				continue;

			fd = ns->sock;

			if (netsock_dispatch(ns, FD_ISSET(fd, &rfd),
										FD_ISSET(fd, &wfd)) < 0)
				netsock_close(ns);
		}
	}
}

#endif

int main(int argc, char **argv)
{
	setup(argc, argv);

#ifndef _WIN32
	setup_signals();
#else
	/* register the event before the handler that signals it, so there is
	 * no window where a ctrl event could find shutdown_evt still NULL */
	shutdown_evt = CreateEvent(NULL, TRUE, FALSE, NULL);
	SetConsoleCtrlHandler(handle_console_ctrl, TRUE);
#endif

	mainloop();

	bye();
	return 0;
}
