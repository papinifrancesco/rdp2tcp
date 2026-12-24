#!/usr/bin/env python3
"""
Drives the POSIX client (client/rdp2tcp) without an RDP session: plays the RDP
client on its stdin/stdout, the rdp2tcp server behind it, and local users.

The first cases check that tunnels work, the others that neither a hostile
server nor a local user can crash the client or reach what they should not.

  usage: posix_client_test.py <path to rdp2tcp> [case...]
"""
import os, resource, select, signal, socket, struct, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

CONN, CLOSE, DATA, PING, BIND, RCONN = range(6)
IPV4, IPV6 = 1, 2

def msg(cmd, tid, body=b''):
	return struct.pack('>IBB', len(body) + 2, cmd, tid) + body

def answer(cmd, tid, err=0):
	return msg(cmd, tid, struct.pack('>BBH4B', err, IPV4, 80, 1, 2, 3, 4))

def free_port():
	with socket.socket() as s:
		s.bind(('127.0.0.1', 0))
		return s.getsockname()[1]

def connect(port):
	s = socket.create_connection(('127.0.0.1', port), 5)
	s.settimeout(5)
	return s

def read_all(s, size=None, timeout=5):
	"""read size bytes, or whatever comes until EOF or the timeout"""
	s.settimeout(timeout)
	out = b''
	try:
		while size is None or len(out) < size:
			d = s.recv(65536)
			if not d: break
			out += d
	except OSError:
		pass
	return out

class Client:
	def __init__(self):
		self.port = free_port()
		self.buf = b''
		self.err = tempfile.TemporaryFile()
		self.p = subprocess.Popen([BIN, '127.0.0.1', str(self.port)], bufsize=0,
				stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err)
		for _ in range(100):
			try:
				self.ctl = connect(self.port)
				break
			except OSError:
				time.sleep(0.05)
		self.send(msg(PING, 0))
		self.sync()

	def __enter__(self):
		return self

	def __exit__(self, *_):
		self.p.kill()
		self.p.wait()

	def send(self, payload, total=None):
		"""one channel message, total being the length announced for it"""
		self.p.stdin.write(struct.pack('=I', len(payload) if total is None else total) + payload)

	def recv(self, cmd=None, timeout=5):
		"""next message sent to the server, skipping those which are not cmd"""
		end = time.time() + timeout
		while True:
			while len(self.buf) >= 4 and len(self.buf) >= 4 + struct.unpack('>I', self.buf[:4])[0]:
				n = 4 + struct.unpack('>I', self.buf[:4])[0]
				m, self.buf = self.buf[4:n], self.buf[n:]
				if cmd is None or m[0] == cmd: return m
			if not select.select([self.p.stdout], [], [], max(0, end - time.time()))[0]: return None
			d = os.read(self.p.stdout.fileno(), 65536)
			if not d: return None
			self.buf += d

	def cmd(self, line, end=b'\n'):
		self.ctl.sendall(line + b'\n')
		out = b''
		while end not in out:
			d = self.ctl.recv(65536)
			if not d: break
			out += d
		return out

	def sync(self):
		"""let the client handle what was sent so far"""
		time.sleep(0.2)

	def check(self):
		"""the client must be running with its controller still answering"""
		self.sync()
		assert self.p.poll() is None, 'client died (%s): %s' % (self.p.returncode, self.log()[-300:])
		s = connect(self.port)
		s.sendall(b'l\n')
		assert b'ctrlsrv' in s.recv(65536), 'controller is gone'

	def log(self):
		self.err.seek(0)
		return self.err.read().decode(errors='replace')

	def forward(self, up=True):
		"""forward tunnel with one connection -> (port, socket, tunnel id)"""
		port = free_port()
		self.cmd(b't 127.0.0.1 %d host 80' % port)
		s = connect(port)
		tid = self.recv(CONN)[1]
		if up:
			self.send(answer(CONN, tid))
			self.sync()
		return port, s, tid

# ---- tunnels work

def test_forward(c):
	_, s, tid = c.forward()
	s.sendall(b'request')
	assert c.recv(DATA) == bytes([DATA, tid]) + b'request'
	data = os.urandom(3000000)
	# messages split anywhere over channel messages, one of them being large
	out = b''.join(msg(DATA, tid, data[i:i+16000]) for i in range(0, len(data), 16000))
	cuts = [0, 3, 7, 5000, 5001, 1900000, len(out)]
	with ThreadPoolExecutor(1) as ex:
		got = ex.submit(read_all, s, len(data))
		for a, b in zip(cuts, cuts[1:]): c.send(out[a:b])
		assert got.result() == data, 'data altered'

def test_socks5(c):
	port = free_port()
	c.cmd(b's 127.0.0.1 %d' % port)
	s = connect(port)
	s.sendall(b'\5\1\0')
	assert read_all(s, 2) == b'\5\0'
	s.sendall(b'\5\1\0\3\4host\0\x50')
	m = c.recv(CONN)
	assert m[2:] == b'\0\x50\0host\0', m
	c.send(answer(CONN, m[1]) + msg(DATA, m[1], b'hello'))
	assert read_all(s, 15) == b'\5\0\0\1\1\2\3\4\0\x50hello'

def test_reverse(c):
	srv = socket.create_server(('127.0.0.1', 0))
	c.cmd(b'r 127.0.0.1 %d 127.0.0.1 9000' % srv.getsockname()[1])
	tid = c.recv(BIND)[1]
	c.send(answer(BIND, tid) + answer(RCONN, tid, 200) + msg(DATA, 200, b'hello'))
	srv.settimeout(5)
	s = srv.accept()[0]
	assert read_all(s, 5) == b'hello'
	s.sendall(b'world')
	assert c.recv(DATA) == bytes([DATA, 200]) + b'world'
	c.send(msg(CLOSE, 200))
	assert read_all(s) == b''

def test_reverse_slow_target(c):
	# a full backlog keeps the client's connect() pending until accept()
	srv = socket.socket()
	srv.bind(('127.0.0.1', 0))
	srv.listen(0)
	fill = [socket.socket() for _ in range(2)]
	for s in fill:
		s.setblocking(False)
		s.connect_ex(srv.getsockname())
	c.cmd(b'r 127.0.0.1 %d 127.0.0.1 9000' % srv.getsockname()[1])
	tid = c.recv(BIND)[1]
	c.send(answer(BIND, tid) + answer(RCONN, tid, 200))
	c.send(msg(DATA, 200, b'first ') + msg(DATA, 200, b'second'))
	c.sync()
	ours = {s.getsockname() for s in fill}
	srv.settimeout(10)
	while True:
		s, addr = srv.accept()
		if addr not in ours: break
	assert read_all(s, 12) == b'first second'
	c.check()

def test_ipv6_answer(c):
	port = free_port()
	c.cmd(b't 127.0.0.1 %d host 80' % port)
	s = connect(port)
	addr = socket.inet_pton(socket.AF_INET6, '2001:db8::1')
	c.send(msg(CONN, c.recv(CONN)[1], struct.pack('>BBH', 0, IPV6, 80) + addr))
	c.sync()
	assert b'[2001:db8::1]:80' in c.cmd(b'l', b'\n\n')

def test_sigint(c):
	c.p.send_signal(signal.SIGINT)
	assert c.p.wait(5) == 0

def test_sigint_in_message(c):
	c.send(b'\0', total=1000)
	c.sync()
	c.p.send_signal(signal.SIGINT)
	assert c.p.wait(5) == 0

# ---- hostile or broken server

def test_huge_length(c):
	c.send(b'\0\0\0\x20' + b'A' * 12)
	c.send(b'B' * 4096, total=0xfffffff8)
	c.sync()
	assert c.p.poll() is None, c.log()[-300:]

def test_unfinished_message(c):
	_, s, tid = c.forward()
	m = msg(DATA, tid, b'x' * 1000)
	c.p.stdin.write(struct.pack('=I', len(m))[:2])
	c.check()
	c.p.stdin.write(struct.pack('=I', len(m))[2:] + m[:500])
	c.check()
	s.sendall(b'request')
	assert c.recv(DATA), 'tunnel stalled'
	c.p.stdin.write(m[500:])
	assert read_all(s, 1000) == b'x' * 1000

def test_abandoned_message(c):
	# the server is given up after 34 seconds, then another one is started
	_, s, tid = c.forward()
	c.send(msg(DATA, tid, b'x' * 1000)[:500], total=5000)
	assert read_all(s, timeout=40) == b''
	c.sync()
	c.send(msg(PING, 0))
	c.check()
	c.forward()[1].sendall(b'request')
	assert c.recv(DATA)[2:] == b'request'

def test_eof_in_message(c):
	c.send(b'abc', total=100)
	c.p.stdin.close()
	assert c.p.wait(5) == 0

def test_reserved_id(c):
	for cmd in (CONN, BIND, RCONN): c.send(answer(cmd, 0xff))
	c.send(msg(DATA, 0xff, b'x' * 64))
	c.send(msg(CLOSE, 0xff))
	c.check()

def test_data_for_listener(c):
	c.cmd(b'r 127.0.0.1 22 127.0.0.1 9000')
	c.send(msg(DATA, c.recv(BIND)[1], b'x' * 64))
	c.check()

def test_answer_type(c):
	for cmd in (BIND, RCONN):
		c.send(answer(cmd, c.forward(up=False)[2], 77))
		c.check()
	assert 'failed to connect' not in c.log(), 'connected on behalf of the server'

def test_socks5_process_answer(c):
	port = free_port()
	c.cmd(b's 127.0.0.1 %d' % port)
	s = connect(port)
	s.sendall(b'\5\1\0')
	assert read_all(s, 2) == b'\5\0'
	s.sendall(b'\5\1\0\1\1\2\3\4\0\x50')
	c.send(msg(CONN, c.recv(CONN)[1], b'\0\0\0\0\0\0\0\1'))
	assert read_all(s) == b''
	c.check()

def test_malformed_message(c):
	c.cmd(b'r 127.0.0.1 22 127.0.0.1 9000')
	listener = c.recv(BIND)[1]
	_, s, tid = c.forward()
	c.send(msg(DATA, tid, b'ONCE') + msg(0x99, 0) + b'garbage')
	c.sync()
	for _ in range(3): c.send(msg(PING, 0))
	assert read_all(s) == b'ONCE', 'commands replayed'
	# back in sync, the port is released on the server then requested again
	assert c.recv(CLOSE)[1] == listener
	assert c.recv(BIND)
	c.check()

def test_stale_data(c):
	port, a, tid = c.forward()
	a.close()
	assert c.recv(CLOSE)[1] == tid
	b = connect(port)
	assert c.recv(CONN)[1] != tid, 'id reused at once'
	c.send(msg(DATA, tid, b'not for b'))
	assert read_all(b, timeout=0.5) == b''

def test_hangup_during_write(c):
	_, s, tid = c.forward()
	c.p.send_signal(signal.SIGSTOP)
	s.close()
	c.send(msg(DATA, tid, b'x' * 100) + msg(DATA, tid, b'y' * 100))
	c.p.send_signal(signal.SIGCONT)
	c.check()

# ---- hostile local user

def test_format_string(c):
	for cmd in (b'x 127.0.0.1 %d ' % free_port(), b'r 127.0.0.1 22 '):
		assert b'%p%n%s 1' in c.cmd(cmd + b'%p%n%s 1').replace(b']:', b' ')
	c.check()

def test_long_names(c):
	c.cmd(b'r ' + b'a' * 600 + b' 22 ' + b'b' * 600 + b' 23')
	assert c.cmd(b'l', b'\n\n').count(b'\0') == 0
	c.check()

def test_endless_line(c):
	s = connect(c.port)
	try:
		for _ in range(16): s.sendall(b'l' * (1 << 20))
	except OSError:
		pass
	else:
		assert False, 'accepted 16MB'
	c.check()

def test_many_sockets(c):
	limit = resource.prlimit(c.p.pid, resource.RLIMIT_NOFILE)[1]
	resource.prlimit(c.p.pid, resource.RLIMIT_NOFILE, (min(limit, 4096), limit))
	socks = []
	for _ in range(1100):
		socks.append(connect(c.port))
		time.sleep(0.002) # the backlog is short
	c.sync()
	assert c.p.poll() is None, c.log()[-300:]
	for s in socks: s.close()
	c.check()

def run(name):
	try:
		with Client() as c: globals()['test_' + name](c)
		return None
	except Exception as e:
		return '%s: %s' % (type(e).__name__, e)

if __name__ == '__main__':
	if len(sys.argv) < 2: sys.exit(__doc__)
	BIN = os.path.abspath(sys.argv[1])
	names = sys.argv[2:] or [n[5:] for n in globals() if n.startswith('test_')]
	hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
	resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 4096), hard))
	failed = 0
	with ThreadPoolExecutor(8) as pool:
		for name, err in zip(names, pool.map(run, names)):
			failed += err is not None
			print('[%s] %s%s' % ('FAIL' if err else 'ok', name, ' -- ' + err if err else ''))
	sys.exit(1 if failed else 0)
