"""Firefox50 candidate legacy evidence transport, derived from the verified standalone diagnostic.
No modern GeckoDriver, profile preparation or browser startup.
"""
import datetime,json,socket,threading,time
NOTIFICATIONS = {"frameUpdate","tabNavigated","tabDetached","tabListChanged","consoleAPICall","pageError","logMessage","networkEvent","networkEventUpdate","evaluationResult"}
class Log:
    def __init__(self, path):
        self.file = path.open('x', encoding='utf-8')
        self.lock = threading.Lock()
        self.origin = time.monotonic()
    def write(self, event, **values):
        row = dict(event=event,
                   local_time=datetime.datetime.now().astimezone().isoformat(),
                   monotonic=time.monotonic(), **values)
        row['elapsed_seconds'] = row['monotonic'] - self.origin
        with self.lock:
            self.file.write(json.dumps(row, ensure_ascii=False) + '\n')
            self.file.flush()
        if event in {'stage', 'error', 'summary', 'cleanup', 'listener_ack', 'greeting'}:
            print(json.dumps(row, ensure_ascii=False), flush=True)
    def close(self):
        self.file.close()

class ActorError(RuntimeError):
    pass

class RDP:
    def __init__(self, log):
        self.log = log
        self.sock = None
        self.buffer = bytearray()
        self.packets = []
        self.pending = None
        self.on_packet = lambda p: None
        self.first_byte = False
    def connect(self, port):
        self.log.write('stage', name='tcp_connect_begin', port=port)
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=15)
        self.log.write('stage', name='tcp_connected', peer=self.sock.getpeername())
    def receive(self, deadline):
        while True:
            colon = self.buffer.find(b':')
            if colon >= 0:
                header = bytes(self.buffer[:colon])
                if not header.isdigit():
                    raise ValueError('Invalid RDP frame header: ' + repr(header))
                size = int(header)
                if not 0 < size <= 32 * 1024 * 1024:
                    raise ValueError('Unexpected RDP packet size')
                if len(self.buffer) >= colon + 1 + size:
                    raw = bytes(self.buffer[colon + 1:colon + 1 + size]).decode('utf-8')
                    del self.buffer[:colon + 1 + size]
                    p = json.loads(raw)
                    if not isinstance(p, dict):
                        raise ValueError('RDP packet is not an object')
                    matched = bool(self.pending and p.get('from') == self.pending[0]
                                   and (p.get('error') or self.pending[2](p)))
                    classification = ('response:' + self.pending[1] if matched else
                                      'notification:' + str(p['type']) if p.get('type') in NOTIFICATIONS else
                                      'typed_packet:' + str(p['type']) if 'type' in p else 'unmatched_packet')
                    self.log.write('rdp_receive', classification=classification,
                                   packet_type=p.get('type'), raw_json=raw, packet=p)
                    self.packets.append(p)
                    self.on_packet(p)
                    return p
            elif len(self.buffer) > 20:
                raise ValueError('RDP header too long')
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout('RDP receive deadline expired')
            self.sock.settimeout(left)
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError('Firefox closed the RDP connection')
            if not self.first_byte:
                self.first_byte = True
                self.log.write('stage', name='first_byte_received', chunk_bytes=len(chunk))
            self.buffer.extend(chunk)
    def request(self, actor, method, predicate, timeout=15, **params):
        if self.pending:
            raise RuntimeError('Only one outstanding request is allowed')
        packet = dict(to=actor, type=method, **params)
        raw = json.dumps(packet, ensure_ascii=False).encode('utf-8')
        self.pending = (actor, method, predicate)
        try:
            self.sock.settimeout(timeout)
            self.log.write('rdp_send', packet=packet)
            self.sock.sendall(str(len(raw)).encode('ascii') + b':' + raw)
            deadline = time.monotonic() + timeout
            while True:
                p = self.receive(deadline)
                if p.get('from') != actor:
                    continue
                if p.get('error'):
                    raise ActorError(json.dumps(p))
                if predicate(p):
                    return p
        finally:
            self.pending = None
    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None

