/**
 * @file events.c
 * async loop helpers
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
#include "r2twin.h"
#include "rdp2tcp.h"
#include "print.h"

extern struct list_head all_tunnels;

/** WaitForMultipleObjects() fails for good above this, which would take the
 * channel and every tunnel down: refuse new tunnels instead */
#define EVENTS_MAX MAXIMUM_WAIT_OBJECTS

/** events which do not belong to a tunnel, see events_init() */
#define EVENTS_RESERVED 3

static unsigned int events_count = 0;
static HANDLE all_events[EVENTS_MAX] = {0, };
static unsigned char evtid_to_tunid[EVENTS_MAX] = {0, };

/** initialize the TS events loop
 * @param[in] wevt TS virtual channel write-event
 * @param[in] revt TS virtual channel read-event
 * @param[in] sevt event signalled when the server must stop */
void events_init(HANDLE wevt, HANDLE revt, HANDLE sevt)
{
	trace_evt("wevt=%x, revt=%x", wevt, revt);
	all_events[0] = wevt;
	all_events[1] = revt;
	all_events[2] = sevt;
	events_count = EVENTS_RESERVED;
}

/** register a network tunnel event
 * @param[in] evt TS virtual channel socket event
 * @param[in] id rdp2tcp tunnel ID
 * @return 0 on success */
int event_add_tunnel(HANDLE evt, unsigned char id)
{
	unsigned int i;

	trace_evt("evt=%x, id=0x%02x", evt, id);

	i = events_count;
	if (i >= EVENTS_MAX)
		return error("too many tunnels, refusing 0x%02x", id);

	all_events[i] = evt;
	evtid_to_tunid[i] = id;

	++events_count;

	return 0;
}

/** register a process tunnel event
 * @param[in] proc child process handle
 * @param[in] re child process read event
 * @param[in] we child process write event
 * @param[in] id rdp2tcp tunnel ID
 * @return 0 on success */
int event_add_process(HANDLE proc, HANDLE re, HANDLE we, unsigned char id)
{
	unsigned int i;

	trace_evt("proc=%x, revt=%x, wevt=%x, id=%u", proc, re, we, id);

	i = events_count;
	if (i+2 >= EVENTS_MAX)
		return error("too many tunnels, refusing 0x%02x", id);

	all_events[i] = proc;
	all_events[i+1] = re; // read overlapped event
	all_events[i+2] = we; // write overlapped event

	evtid_to_tunid[i] = id;
	evtid_to_tunid[i+1] = id;
	evtid_to_tunid[i+2] = id;

	events_count += 3;

	return 0;
}

/** remove events associated with a rdp2tcp tunnel
 * @param[in] id rdp2tcp tunnel ID */
void event_del_tunnel(unsigned char id)
{
	unsigned int i, j;

	trace_evt("id=0x%02x", id);

	for (i=EVENTS_RESERVED, j=0; i<events_count; ++i) {
		if (evtid_to_tunid[i] == id)
			++j;
		else if (j)
			break;
	}

	if (j > 0) {
		if (i < events_count) {
			memmove(&evtid_to_tunid[i-j], &evtid_to_tunid[i],
						sizeof(evtid_to_tunid[0]) * (events_count-i));
			memmove(&all_events[i-j], &all_events[i],
						sizeof(all_events[0]) * (events_count-i));
		}
		events_count -= j;
	}
}

/** wait for tunnel events
 * @param[out] out_tun tunnel associated with last event
 * @param[out] out_h last event handle
 * @return the last event type (EVT_xxx) or -1 on error */
int event_wait(tunnel_t **out_tun, HANDLE *out_h)
{
	DWORD ret, off;
	tunnel_t *tun;

	off = (channel_write_pending() ? 0 : 1);

	ret = WaitForMultipleObjects(events_count-off, &all_events[off], FALSE,
											RDP2TCP_PING_DELAY*1000);
	
	if (ret == WAIT_FAILED) {
		assert(GetLastError() != ERROR_INVALID_HANDLE);
		return syserror("WaitForMultipleObjects");
	}

	if (ret == WAIT_TIMEOUT)
		return EVT_PING;

	ret = ret - WAIT_OBJECT_0 + off;
	trace_evt("off=%i --> 0x%x (evt=0x%x)", off, ret, all_events[ret]);

	switch (ret) {
		case 0: return EVT_CHAN_WRITE;
		case 1: return EVT_CHAN_READ;
		case 2: return EVT_SHUTDOWN;
	}

	tun = tunnel_lookup(evtid_to_tunid[ret]);
	if (!tun)
		return error("invalid tunnel event 0x%02x", evtid_to_tunid[ret]);

	*out_tun = tun;
	*out_h   = all_events[ret];
	return EVT_TUNNEL;
}


