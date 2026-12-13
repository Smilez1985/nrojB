"""Minimal telnet client for Python 3.13, where the stdlib module is gone.

Only the surface Bjorn uses is implemented: Telnet(host, port), read_until(),
write(), expect() and close(). Telnet option negotiation (IAC sequences) is
stripped instead of interpreted - Bjorn only logs in and runs shell commands,
so answering the negotiation is not needed.
"""

import socket
import time

__all__ = ["Telnet", "TelnetError"]

IAC = 255
DONT, DO, WONT, WILL, SB, SE = 254, 253, 252, 251, 250, 240


class TelnetError(Exception):
    pass


def _strip_iac(data):
    """Remove telnet commands from a byte string, leaving the payload."""
    if IAC not in data:
        return data
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        byte = data[i]
        if byte != IAC:
            out.append(byte)
            i += 1
            continue
        if i + 1 >= n:
            break
        command = data[i + 1]
        if command == IAC:                 # escaped 255
            out.append(IAC)
            i += 2
        elif command in (DO, DONT, WILL, WONT):
            i += 3                         # command + option
        elif command == SB:                # subnegotiation: skip to IAC SE
            end = data.find(bytes([IAC, SE]), i + 2)
            i = n if end < 0 else end + 2
        else:
            i += 2
    return bytes(out)


class Telnet:
    def __init__(self, host=None, port=23, timeout=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(0.2)
        self.buffer = b""

    # -- input ---------------------------------------------------------
    def _fill(self, deadline):
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                return False
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError as exc:
                raise TelnetError(str(exc))
            if not chunk:
                return False
            self.buffer += _strip_iac(chunk)
            return True

    def read_until(self, match, timeout=None):
        if isinstance(match, str):
            match = match.encode()
        deadline = time.time() + (timeout if timeout is not None else (self.timeout or 3600))
        while match not in self.buffer:
            if not self._fill(deadline):
                break
        index = self.buffer.find(match)
        if index < 0:
            data, self.buffer = self.buffer, b""
            return data
        end = index + len(match)
        data, self.buffer = self.buffer[:end], self.buffer[end:]
        return data

    def expect(self, patterns, timeout=None):
        """Return (index, match, data) like the stdlib, or (-1, None, data)."""
        encoded = [p.encode() if isinstance(p, str) else p for p in patterns]
        deadline = time.time() + (timeout if timeout is not None else (self.timeout or 3600))
        while True:
            best = None
            for index, pattern in enumerate(encoded):
                found = self.buffer.find(pattern)
                if found >= 0 and (best is None or found < best[1]):
                    best = (index, found, pattern)
            if best is not None:
                index, start, pattern = best
                end = start + len(pattern)
                data, self.buffer = self.buffer[:end], self.buffer[end:]
                return (index, self.buffer[:0] + pattern, data)
            if not self._fill(deadline):
                data, self.buffer = self.buffer, b""
                return (-1, None, data)

    # -- output --------------------------------------------------------
    def write(self, data):
        if isinstance(data, str):
            data = data.encode()
        self.sock.sendall(data)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
