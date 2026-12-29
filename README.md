# rdp2tcp 0.1 (open TCP tunnel through RDP)

![rdp2tcp architecture and data flow](docs/rdp2tcp-flow.svg)

rdp2tcp was created by **Nicolas Collignon**, who released it in 2010
([original project](http://rdp2tcp.sourceforge.net/)). The idea, the protocol
and the foundations of this code are his, and we are grateful to him and to
those who have improved it since: Gerardo Junior, VYSE V.E.O, Anton Sergeev and
Oleksii Shevchuk.

We carry the project on here as an independent repository, which leaves us free
to choose its direction and to change it at our own pace. It keeps the original
license, the [GNU GPL v3](COPYING) or later.

## Clone

```sh
git clone https://github.com/papinifrancesco/rdp2tcp.git [RDP2TCP FOLDER]
cd [RDP2TCP FOLDER]
```

## Build

```sh
make client          # Linux/POSIX client -> client/rdp2tcp
make server-mingw32  # Windows server     -> server/rdp2tcp.exe
```

To use the Microsoft RDP client (`mstsc.exe`) on Windows instead of FreeRDP,
also build the Windows client helper and the virtual channel plugin:

```sh
make client-mingw32  # -> client/rdp2tcp.exe
make plugin-mingw32  # -> plugin/rdp2tcp_vc.dll
```

The POSIX client needs `gcc`, and the Windows binaries are cross-compiled with
mingw-w64: install `mingw64-gcc` on Fedora or `gcc-mingw-w64-x86-64` on Debian
and Ubuntu. See [plugin/README.md](plugin/README.md) for installing and
configuring the `mstsc.exe` plugin.

## Quick start

### Local host (Linux with FreeRDP)

```sh
xfreerdp /u:[USER] /p:[PASSWORD] /v:[HOST] /rdp2tcp:[RDP2TCP FOLDER]/client/rdp2tcp
```

### Local host (Windows with mstsc.exe)

Register `plugin/rdp2tcp_vc.dll` with `client/rdp2tcp.exe` beside it, then
connect normally with `mstsc.exe`. See [plugin/README.md](plugin/README.md) for
the registry commands and optional logging.

### Remote host (Windows)

Upload `server/rdp2tcp.exe` to the remote Windows session and run it from
`cmd.exe` (no administrator privileges are required).

### Controller

Once you see `virtual channel connected` in the client output, manage tunnels
with [tools/rdp2tcp.py](tools/rdp2tcp.py):

```sh
./tools/rdp2tcp.py help
./tools/rdp2tcp.py add forward 127.0.0.1 10001 127.0.0.1 8000
curl 127.0.0.1:10001
```

Other examples:

```sh
./tools/rdp2tcp.py add reverse 127.0.0.1 8080 0.0.0.0 9090
./tools/rdp2tcp.py add process 127.0.0.1 4444 cmd.exe
./tools/rdp2tcp.py add socks5  127.0.0.1 1080
./tools/rdp2tcp.py info
./tools/rdp2tcp.py del 127.0.0.1 10001
```

## How it works

rdp2tcp tunnels network streams and process I/O over an already established RDP
session using a static virtual channel (`rdp2tcp`), so no additional ports need
to be opened through the firewall.

Features:

- TCP port forwarding (`t`)
- Reverse TCP port forwarding (`r`)
- Process stdin/stdout forwarding (`x`)
- Minimal SOCKS5 proxy support (`s`)

### Data flow

The codebase is split into two cooperating programs bridged by the RDP client
and server (see the [diagram](docs/rdp2tcp-flow.svg) above):

1. **Control plane (local)** — A controller such as
   [tools/rdp2tcp.py](tools/rdp2tcp.py) connects to the client's TCP controller
   socket (default `127.0.0.1:8477`) and sends newline-terminated ASCII commands
   to add, list, or remove tunnels.
2. **Client side** — The RDP client (`xfreerdp`, `mstsc.exe` via
   `rdp2tcp_vc.dll`, or legacy patched `rdesktop`) spawns the rdp2tcp client
   with anonymous pipes on its `stdin`/`stdout`. The client accepts local TCP
   or SOCKS5 connections, assigns a 1-byte tunnel `id`, and multiplexes each
   stream into framed messages on the pipe.
3. **RDP virtual channel** — Messages travel bidirectionally inside the
   encrypted RDP connection on the `"rdp2tcp"` static virtual channel, using the
   frame layout `[4-byte length][cmd][id][payload]` with commands `CONN`,
   `BIND`, `RCONN`, `DATA`, `CLOSE`, and a `PING` keepalive every 30 seconds.
4. **Server side** — `server/rdp2tcp.exe` opens the `"rdp2tcp"` channel via
   `wtsapi32.dll` (`WTSVirtualChannelOpen`), demultiplexes frames by `id`, and
   uses asynchronous I/O to connect to target TCP hosts, bind reverse listeners,
   or spawn child processes and relay their `stdin`/`stdout` back through the
   channel.

### Client usage and controller protocol

```text
rdp2tcp [HOST [PORT]]
```

- `HOST`: controller listen address (default `127.0.0.1`)
- `PORT`: controller listen port (default `8477`)

Once started, connect to the controller port and send ASCII commands terminated
by `\n`:

| Command | Description |
| --- | --- |
| `l` | List managed tunnels and active connections |
| `- LHOST LPORT` | Remove the tunnel bound at `LHOST:LPORT` |
| `s LHOST LPORT` | Start a SOCKS5 proxy at `LHOST:LPORT` |
| `x LHOST LPORT CMD` | Forward local `LHOST:LPORT` to `CMD` stdin/stdout on the server |
| `t LHOST LPORT RHOST RPORT` | Forward local `LHOST:LPORT` to remote `RHOST:RPORT` |
| `r LHOST LPORT RHOST RPORT` | Bind remote `RHOST:RPORT` and forward connections to local `LHOST:LPORT` |

### Server usage and upload helper

```text
rdp2tcp.exe [vname]
```

- `vname`: optional static virtual channel name (default `rdp2tcp`).

If RDP file sharing and clipboard redirection are disabled by policy,
[tools/rdpupload](tools/rdpupload) can encode `server/rdp2tcp.exe` into X11
keystroke sequences played back with `xte`
([xautomation](http://hoopajoo.net/projects/xautomation.html)):

1. Start the RDP session with the rdp2tcp client attached.
2. Run `tools/rdpupload -x -f vb server/rdp2tcp.exe | xte` and focus the RDP
   window within 5 seconds (keep it focused until typing finishes).
3. Run the uploaded VBScript on the remote host to decode `rdp2tcp.exe`, then
   start `rdp2tcp.exe`.

### Legacy `rdesktop` support

Older `rdesktop` versions require the out-of-process (OOP) virtual channel
patch described in [INSTALL](INSTALL):

```sh
rdesktop -r addin:rdp2tcp:/path/to/rdp2tcp <host>
```

Multiple client instances can share one session on separate virtual channels
and controller ports:

```sh
rdesktop -r addin:rdp2tcp-1:/path/to/rdp2tcp:127.0.0.1:8477 \
         -r addin:rdp2tcp-2:/path/to/rdp2tcp:127.0.0.1:8478 <host>
```

For common troubleshooting questions, see [FAQ](FAQ).

## Development

- Enable `-DDEBUG` in the relevant `Makefile` for debug logging.
- Use [client/memcheck.sh](client/memcheck.sh) to run the client under
  `valgrind` as an RDP channel wrapper.
- Generate Doxygen documentation with:
  - `doxygen Doxyfile-client` → `docs/client/html`
  - `doxygen Doxyfile-server` → `docs/server/html`
- Environment variables:
  - `DEBUG`: verbosity from `-1` to `2`
  - `TRACE`: hex bitmask (`00` to `ff`) selecting function traces:

| Bit | Subsystem |
| --- | --- |
| 0 | I/O buffer management |
| 1 | Network sockets |
| 2 | RDP virtual channel |
| 3 | Event loop |
| 4 | Processes |
| 5 | rdp2tcp controller |
| 6 | Tunnel management |
| 7 | SOCKS5 protocol |

Original project documentation: http://rdp2tcp.sourceforge.net/
