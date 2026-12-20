"""mitmproxy addon: append every flow to a JSON-lines file as it happens.

mitmweb -s mitmcapture.py --set capture_file=PATH/flows.jsonl
"""

import base64
import json
import time

from mitmproxy import ctx

STREAM_OVER = 5 * 1024 * 1024  # bigger responses (model downloads) are streamed, not stored


def body(content):
    if not content:
        return {"text": ""}
    try:
        return {"text": content.decode("utf-8")}
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(content).decode()}


def client_port(flow_or_conn):
    conn = getattr(flow_or_conn, "client_conn", flow_or_conn)
    return conn.peername[1] if conn.peername else None


def server_addr(conn):
    return f"{conn.address[0]}:{conn.address[1]}" if conn.address else None


class Capture:
    def __init__(self):
        self.idle_tls = {}  # TLS connections that haven't sent anything yet

    def load(self, loader):
        loader.add_option("capture_file", str, "flows.jsonl", "File to append captured events to")

    def running(self):
        self.out = open(ctx.options.capture_file, "a")

    def write(self, record):
        self.out.write(json.dumps(record) + "\n")
        self.out.flush()

    def requestheaders(self, flow):
        self.idle_tls.pop(flow.client_conn.id, None)

    def responseheaders(self, flow):
        size = flow.response.headers.get("content-length", "")
        if size.isdigit() and int(size) > STREAM_OVER:
            flow.metadata["streamed_bytes"] = 0

            def count(chunk):
                flow.metadata["streamed_bytes"] += len(chunk)
                return chunk

            flow.response.stream = count

    def response(self, flow):
        self.write(self.http_record(flow))

    def error(self, flow):
        self.write(self.http_record(flow))

    def http_record(self, flow):
        req, resp = flow.request, flow.response
        return {
            "type": "http",
            "time": req.timestamp_start,
            "client_port": client_port(flow),
            "method": req.method,
            "url": req.pretty_url,
            "host": req.pretty_host,
            "request_headers": dict(req.headers),
            "request_body": body(req.get_content(strict=False)),
            "status": resp.status_code if resp else None,
            "response_headers": dict(resp.headers) if resp else {},
            "response_body": body(resp.get_content(strict=False))
            if resp and not resp.stream
            else {},
            "streamed_bytes": flow.metadata.get("streamed_bytes"),
            "error": flow.error.msg if flow.error else None,
        }

    def websocket_message(self, flow):
        self.idle_tls.pop(flow.client_conn.id, None)
        msg = flow.websocket.messages[-1]
        self.write(
            {
                "type": "websocket",
                "time": msg.timestamp,
                "client_port": client_port(flow),
                "url": flow.request.pretty_url,
                "from_client": msg.from_client,
                "body": body(msg.content),
            }
        )

    def tcp_message(self, flow):
        self.raw_message("tcp", flow)

    def udp_message(self, flow):
        self.raw_message("udp", flow)

    def raw_message(self, kind, flow):
        self.idle_tls.pop(flow.client_conn.id, None)
        msg = flow.messages[-1]
        self.write(
            {
                "type": kind,
                "time": msg.timestamp,
                "client_port": client_port(flow),
                "server": server_addr(flow.server_conn),
                "sni": flow.client_conn.sni,
                "from_client": msg.from_client,
                "body": body(msg.content),
            }
        )

    def dns_response(self, flow):
        self.dns_record(flow)

    def dns_error(self, flow):
        self.dns_record(flow)

    def dns_record(self, flow):
        resp = flow.response
        self.write(
            {
                "type": "dns",
                "time": flow.request.timestamp,
                "client_port": client_port(flow),
                "questions": [q.to_json() for q in flow.request.questions],
                "answers": [a.to_json() for a in resp.answers] if resp else [],
                "error": flow.error.msg if flow.error else None,
            }
        )

    def tls_failed_client(self, data):
        self.tls_failure("client", data)

    def tls_failed_server(self, data):
        self.tls_failure("server", data)

    def tls_failure(self, side, data):
        self.idle_tls.pop(data.context.client.id, None)
        self.write(
            {
                "type": "tls_failed",
                "time": time.time(),
                "side": side,
                "client_port": client_port(data.context.client),
                "sni": data.context.client.sni,
                "server": server_addr(data.context.server),
                "error": data.conn.error,
            }
        )

    # A TLS connection that closes without sending anything usually means the client rejected
    # our certificate after the handshake (OkHttp pinning works this way).
    def tls_established_client(self, data):
        client = data.context.client
        self.idle_tls[client.id] = {
            "time": time.time(),
            "client_port": client_port(client),
            "sni": client.sni,
            "server": server_addr(data.context.server),
        }

    # mitmproxy sometimes never reports the client closing, so whichever close comes first counts.
    def client_disconnected(self, client):
        self.report_idle(client.id, time.time())

    def server_disconnected(self, data):
        self.report_idle(data.client.id, time.time())

    def report_idle(self, client_id, closed):
        idle = self.idle_tls.pop(client_id, None)
        if idle:
            self.write({"type": "tls_no_request", **idle, "closed": closed})

    def done(self):
        for client_id in list(self.idle_tls):
            self.report_idle(client_id, None)
        self.out.close()


addons = [Capture()]
