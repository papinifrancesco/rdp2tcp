/**
 * @file main.c
 * main loop
 * @mainpage main server loop
 * @section sec_ts virtual channel
 * @li channel.c
 * @section sec_tun rdp2tcp tunnels
 * @li tunnel.c
 * @li process.c
 * @section sec_aio async helpers
 * @li events.c
 * @li aio.c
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
#include "print.h"
#include "rdp2tcp.h"
#include "r2twin.h"

#include <stdio.h>
#include <time.h>

/** 1 once the user asked to stop */
static volatile LONG killme = 0;
/** signalled along with killme, to wake up the main thread */
static HANDLE shutdown_evt;

/**
 * windows runs this in a thread of its own, while the main one may be using
 * the channel and the tunnels: only ask the main thread to stop
 */
static BOOL WINAPI on_signal(DWORD sig)
{
	switch (sig) {
		case CTRL_C_EVENT:
		case CTRL_BREAK_EVENT:
		case CTRL_CLOSE_EVENT:
			// asked twice, the main thread is stuck: let windows end the process
			if (InterlockedExchange(&killme, 1))
				return FALSE;

			SetEvent(shutdown_evt);

			/* the process is terminated as soon as this returns, or after 5
			 * seconds: leave the main thread the time to stop the children */
			if (sig == CTRL_CLOSE_EVENT)
				Sleep(5000);
			return TRUE;
	}

	return FALSE;
}

static void setup(void)
{
	print_init();
	net_init();

	shutdown_evt = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (!shutdown_evt) {
		syserror("CreateEvent");
		exit(1);
	}
	SetConsoleCtrlHandler(on_signal, TRUE);
}

static void usage(char *n)
{
	fprintf(stderr, "usage: %s [vname]\n", n);
	exit(0);
}

static time_t last_ping = 0;

static int ping(time_t *now)
{

	time(now);
	if (!last_ping || (last_ping + RDP2TCP_PING_DELAY - 1 < *now)) {
		last_ping = *now;
		return channel_write(R2TCMD_PING, 0, NULL, 0);
	}

	return 0;
}

int main(int argc, char **argv)
{
	int ret;
	const char *chan_name;
	tunnel_t *tun;
	HANDLE h;
	time_t now;

	if (argc > 2)
		usage(argv[0]);

	chan_name = (argc == 2 ? argv[1] : RDP2TCP_CHAN_NAME);

	setup();

	do {
		if (channel_init(chan_name, shutdown_evt))
			break;

		ret = ping(&now);

		// I/O loop
		while ((ret >= 0) && !killme) {

			switch (event_wait(&tun, &h)) {

				case EVT_CHAN_WRITE: // virtual channel outgoing data
					debug(0, "EVT_CHAN_WRITE");
					ret = channel_write_event();
					if (!ret)
						last_ping = now;
					break;

				case EVT_CHAN_READ: // virtual channel incoming data
					debug(0, "EVT_CHAN_READ");
					ret = channel_read_event();
					if (ret >= 0)
						ping(&now);
					break;

				case EVT_TUNNEL: // tcp tunnel incoming/outgoing data
					debug(0, "EVT_TUNNEL");
					ret = tunnel_event(tun, h);
					break;

				case EVT_PING: // ping delay
					if (channel_is_connected()) {
						debug(0, "EVT_PING");
						ret = ping(&now);
					} else {
						debug(0, "channel still disconnected");
					}
					break;

				default: // error or EVT_SHUTDOWN
					ret = -1;

			}

		}

		channel_kill();

		/* Every tunnel still open at this point -- its socket or spawned
		 * process, its pipe handles, its event-array slots -- belongs to
		 * the connection that just died. channel_init() on the next pass
		 * calls events_init(), which starts over with an empty array and so
		 * forgets where those slots were, but does nothing to actually
		 * close them: they'd survive as untracked state, with nothing
		 * left driving their I/O. Found live: a channel bounce under load
		 * followed several minutes later by "GetOverlappedResult: the
		 * handle is invalid" and a permanent freeze, consistent with
		 * exactly this. So the cleanup belongs here, on every reconnect
		 * and not only on exit. */
		tunnels_kill();

	} while (WaitForSingleObject(shutdown_evt, 1000) == WAIT_TIMEOUT);

	net_exit();
	return 0;
}

