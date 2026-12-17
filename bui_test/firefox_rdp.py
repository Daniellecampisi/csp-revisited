"""Mozilla RDP transport for an already enabled/forwarded Android debug socket.

This module cannot start Firefox, prepare a profile, or clear application data.
Each request and response is retained for evidence. Actor discovery precedes use.
"""
import json
import socket
import time


class RDP:
    def __init__(self, port, timeout=20):
        self.socket = socket.create_connection(('127.0.0.1', int(port)), timeout)
        self.buffer = b''
        self.packets = []
        self.requests = []
        self.greeting = self.receive()

    def receive(self, timeout=None):
        if timeout is not None:
            self.socket.settimeout(timeout)
        while b':' not in self.buffer:
            data = self.socket.recv(65536)
            if not data: raise EOFError('RDP socket closed')
            self.buffer += data
        length, rest = self.buffer.split(b':', 1)
        size = int(length)
        while len(rest) < size:
            data = self.socket.recv(65536)
            if not data: raise EOFError('RDP packet truncated')
            rest += data
        packet = json.loads(rest[:size])
        self.buffer = rest[size:]
        self.packets.append(packet)
        return packet

    def send(self, actor, method, **params):
        packet = dict(to=actor, type=method, **params)
        data = json.dumps(packet, ensure_ascii=False).encode('utf-8')
        self.requests.append(packet)
        self.socket.sendall(str(len(data)).encode() + b':' + data)

    def call(self, actor, method, timeout=20, **params):
        self.send(actor, method, **params)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            packet = self.receive(max(.1, deadline-time.monotonic()))
            if packet.get('from') == actor and 'type' not in packet:
                if packet.get('error'): raise RuntimeError(packet)
                return packet
        raise TimeoutError(method)

    def drain(self, seconds=1):
        deadline = time.monotonic()+seconds
        while time.monotonic() < deadline:
            try: self.receive(max(.05, deadline-time.monotonic()))
            except socket.timeout: break

    def evaluate(self, console, expression, timeout=15):
        offset = len(self.packets)
        reply = self.call(console, 'evaluateJSAsync', text=expression, timeout=timeout)
        deadline = time.monotonic()+timeout
        while True:
            found = [p for p in self.packets[offset:] if p.get('type') == 'evaluationResult'
                     and p.get('resultID') == reply['resultID'] and p.get('from') == console]
            if found:
                value = found[-1]
                if value.get('hasException') or value.get('error'):
                    raise RuntimeError(value)
                result = value.get('result')
                if isinstance(result, dict) and result.get('type') == 'longString':
                    result = self.call(result['actor'], 'substring', start=0, end=result['length'])['substring']
                return result
            self.receive(max(.1, deadline-time.monotonic()))

    def close(self):
        self.socket.close()


if __name__ == '__main__':
    import sys
    from pathlib import Path
    p = Path(sys.argv[2]); r = RDP(sys.argv[1], timeout=60)
    try:
        root = r.call('root', 'getRoot')
        tabs = r.call('root', 'listTabs')
        p.write_text(json.dumps(dict(greeting=r.greeting, root=root, tabs=tabs,
                                   requests=r.requests, packets=r.packets), indent=2))
        print(json.dumps(dict(greeting=r.greeting,root=root,tabs=tabs),indent=2))
    finally:r.close()
