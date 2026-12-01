"""Small raw BiDi recorder for Firefox diagnostics; no Chrome log emulation."""
import json
import websocket


class Recorder:
    def __init__(self, driver):
        self.url = driver.capabilities.get("webSocketUrl")
        if not isinstance(self.url, str):
            raise RuntimeError(f"No BiDi URL returned: {self.url!r}")
        self.socket = websocket.create_connection(self.url, timeout=8, suppress_origin=True)
        self.events = []
        self.counter = 0
        self.call("session.subscribe", {"events": ["log.entryAdded", "network.fetchError"]})

    def call(self, method, params):
        self.counter += 1
        self.socket.settimeout(8)
        self.socket.send(json.dumps(dict(id=self.counter, method=method, params=params)))
        while True:
            msg = json.loads(self.socket.recv())
            if msg.get("id") == self.counter:
                if msg.get("type") == "error":
                    raise RuntimeError(str(msg))
                return msg.get("result")
            self.events.append(msg)

    def drain(self):
        self.socket.settimeout(.3)
        try:
            while True:
                self.events.append(json.loads(self.socket.recv()))
        except websocket.WebSocketTimeoutException:
            pass
        return self.events

    def close(self):
        self.socket.close()


def blob_csp_evidence(events, contexts, href, report_url):
    """Require both exact document context and tracked request in a real CSP error."""
    def walk(nodes):
        for node in nodes:
            yield node
            yield from walk(node.get("children") or [])
    ids = {n["context"] for n in walk(contexts.get("contexts", [])) if n.get("url") == href}
    return [e for e in events if e.get("method") == "log.entryAdded"
            and e.get("params", {}).get("source", {}).get("context") in ids
            and report_url in e.get("params", {}).get("text", "")
            and all(term in e["params"]["text"] for term in
                    ("Content-Security-Policy", "connect-src", "blocked", "violat"))]
