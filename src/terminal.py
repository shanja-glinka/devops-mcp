"""Ephemeral PTY owner. Runs over SSH with the target's standard library."""
import codecs
import errno
import fcntl
import json
import os
import pty
import re
import select
import signal
import shlex
import socket
import struct
import sys
import termios
import time

clock = time.monotonic
CAPACITY = 256 * 1024
KEYS = {"Ctrl-C": b"\x03", "Ctrl-D": b"\x04", "Ctrl-Z": b"\x1a",
        "Enter": b"\r", "Tab": b"\t", "Escape": b"\x1b",
        "Up": b"\x1b[A", "Down": b"\x1b[B", "Left": b"\x1b[D", "Right": b"\x1b[C"}


def send(sock, data):
    sock.sendall(json.dumps(data).encode() + b"\n")


def receive(sock):
    with sock.makefile("rb") as stream:
        return json.loads(stream.readline())


def resize(fd, req):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", req["rows"], req["cols"], 0, 0))


class Terminal:
    def __init__(self, req):
        self.buffer = b""
        self.total = self.delivered = 0
        self.pending = b""
        self.prompt = os.urandom(16).hex().encode()
        self.status = None
        self.ready = self.closed = False
        self.idle = req["idle_seconds"]
        self.last = clock()
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                resize(0, req)
                attrs = termios.tcgetattr(0)
                attrs[3] &= ~termios.ECHO
                termios.tcsetattr(0, termios.TCSANOW, attrs)
                os.environ.update(req.get("env", {}))
                if req.get("cwd"):
                    os.chdir(req["cwd"])
                shell = "bash" if os.path.isfile("/bin/bash") else "sh"
                os.environ.update(BASH_SILENCE_DEPRECATION_WARNING="1", PS1=self.prompt.decode() + "$?" + "!", PS2="", TERM="dumb", HISTFILE="/dev/null")
                args = [shell] + (["--noprofile", "--norc"] if shell == "bash" else []) + ["-i"]
                os.execvp(shell, args)
            except Exception:
                os.write(2, b"Terminal startup failed. Check cwd and shell.\n")
                os._exit(127)
        os.set_blocking(self.fd, False)

    def append(self, chunk):
        self.buffer = (self.buffer + chunk)[-CAPACITY:]
        self.total += len(chunk)

    def drain(self):
        try:
            chunk = os.read(self.fd, 65536)
        except BlockingIOError:
            return
        except OSError as e:
            if e.errno != errno.EIO:
                raise
            chunk = b""
        if not chunk:
            self.append(self.pending)
            self.closed = True
            return
        # The private prompt is never returned, even across a split PTY read.
        data = self.pending + chunk
        self.pending = b""
        while data:
            pos = data.find(self.prompt)
            if pos == -1:
                for n in range(min(len(self.prompt) - 1, len(data)), 0, -1):
                    if data.endswith(self.prompt[:n]):
                        self.pending, data = data[-n:], data[:-n]
                        break
                self.append(data)
                break
            self.append(data[:pos])
            tail = data[pos + len(self.prompt):]
            match = re.match(rb"(\d{1,3}|\$\?)!", tail)
            if not match:
                self.pending = data[pos:] if len(tail) < 4 else b""
                break
            self.ready = True
            self.status = int(match[1]) if match[1].isdigit() else None
            data = tail[match.end():]

    def wait(self, deadline, until_prompt):
        while not self.closed and clock() < deadline:
            if until_prompt and self.ready:
                break
            if not select.select([self.fd], [], [], max(0, deadline - clock()))[0]:
                break
            self.drain()
            if not until_prompt:
                break

    def interact(self, req):
        self.last = clock()
        if req.get("action") == "close":
            self.closed = True
            return {"state": "closed"}
        if req.get("resize"):
            resize(self.fd, req)
        cursor = req.get("cursor", self.delivered)
        if cursor > self.total:
            return {"state": "error", "reason": "Cursor is beyond the current output."}
        data = req.get("raw", "").encode()
        if "line" in req:
            line = req["line"]
            if self.ready:
                # A compound script has one completion prompt. Shell variables
                # and cd remain in this shell, including for multiline input.
                line = "eval " + shlex.quote(line)
            data = line.encode() + b"\n"
        if "key" in req:
            data = KEYS[req["key"]]
        deadline = clock() + req["wait_ms"] / 1000
        if data and not self.closed:
            self.ready = False
            self.status = None
            # A large paste must not block output draining.
            end = clock() + 5
            view = memoryview(data)
            while view and not self.closed:
                readable, writable, _ = select.select([self.fd], [self.fd], [], 0.1)
                if readable:
                    self.drain()
                if writable and not self.closed:
                    view = view[os.write(self.fd, view[:4096]):]
                if clock() > end:
                    return {"state": "unknown", "reason": "Partial input possible. Read before sending again."}
            self.wait(deadline, True)
        elif cursor >= self.total and not self.ready:
            self.wait(deadline, False)
        start = max(cursor, self.total - len(self.buffer))
        index = start + len(self.buffer) - self.total
        page = self.buffer[index:index + req["limit"]]
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        output = decoder.decode(page, final=self.closed and start + len(page) == self.total)
        offset = start + len(page) - len(decoder.getstate()[0])
        self.delivered = max(self.delivered, offset)
        self.last = clock()
        result = dict(state="closed" if self.closed else "ready" if self.ready else "active",
                      output=output.replace("\r\n", "\n"), cursor=offset, more=offset < self.total)
        if start > cursor:
            result["dropped_bytes"] = start - cursor
        if self.ready:
            result["code"] = self.status
        try:
            result["cwd"] = os.readlink("/proc/%d/cwd" % self.pid)
        except OSError:
            pass
        return result

    def serve(self, listener):
        try:
            self.wait(clock() + 3, True)
            while not self.closed:
                # Silent foreground work can run past the shell idle deadline.
                # A detached job has a separate lifetime and never enters here.
                ttl = self.idle if self.ready else max(86400, self.idle)
                left = self.last + ttl - clock()
                if left <= 0:
                    break
                ready = select.select([listener, self.fd], [], [], left)[0]
                if self.fd in ready:
                    self.drain()
                if listener in ready:
                    with listener.accept()[0] as client:
                        client.settimeout(5)
                        try:
                            send(client, self.interact(receive(client)))
                        except (OSError, ValueError, KeyError):
                            pass
        finally:
            os.close(self.fd)
            try:
                os.kill(self.pid, signal.SIGHUP)
                for _ in range(10):
                    if os.waitpid(self.pid, os.WNOHANG)[0]:
                        return
                    time.sleep(.05)
                os.kill(self.pid, signal.SIGKILL)
                os.waitpid(self.pid, 0)
            except (ProcessLookupError, ChildProcessError):
                pass


def main(req):
    os.umask(0o077)
    directory = "/tmp/devops-pty-" + req["socket"]
    address = directory + "/io"
    if req["action"] == "open":
        os.mkdir(directory, 0o700)
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(address)
        listener.listen(16)
        if os.fork() == 0:
            try:
                os.setsid()
                null = os.open(os.devnull, os.O_RDWR)
                for fd in (0, 1, 2):
                    os.dup2(null, fd)
                os.close(null)
                listener.set_inheritable(False)
                Terminal(req).serve(listener)
            finally:
                listener.close()
                os.unlink(address)
                os.rmdir(directory)
                os._exit(0)
        listener.close()
    try:
        info = os.lstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o077 or not os.path.isdir(directory) or os.path.islink(directory):
            return {"state":"lost"}
    except FileNotFoundError:
        return {"state":"lost"}
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(12 + req["wait_ms"] / 1000)
        try:
            client.connect(address)
        except (FileNotFoundError, ConnectionRefusedError):
            return {"state": "lost"}
        send(client, req)
        return receive(client)


try:
    print(json.dumps(main(json.load(sys.stdin))))
except Exception:
    print(json.dumps({"state": "unknown", "reason": "Transport interrupted. Inspect the terminal before retrying."}))
