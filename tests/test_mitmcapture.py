import json

import pytest
from mitmproxy.proxy.context import Context
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.test import taddons, tflow
from mitmproxy.tls import TlsData

import mitmcapture


def tls_established(addon, conn, options):
    addon.tls_established_client(TlsData(conn=conn, context=Context(conn, options)))


@pytest.fixture(scope="module")
def output(tmp_path_factory):
    out = tmp_path_factory.mktemp("capture") / "flows.jsonl"
    addon = mitmcapture.Capture()
    with taddons.context(addon) as tctx:
        tctx.configure(addon, capture_file=str(out))
        addon.running()

        addon.response(tflow.tflow(resp=True))
        addon.error(tflow.tflow(err=True))

        big = tflow.tflow(resp=True)
        big.response.headers["content-length"] = str(50 * 1024 * 1024)
        addon.responseheaders(big)
        for _ in range(3):
            big.response.stream(b"x" * 1000)
        addon.response(big)

        small = tflow.tflow(resp=True)
        small.response.headers["content-length"] = "10"
        addon.responseheaders(small)
        addon.response(small)

        addon.websocket_message(tflow.twebsocketflow())
        addon.tcp_message(tflow.ttcpflow())
        addon.udp_message(tflow.tudpflow())
        addon.dns_response(tflow.tdnsflow(resp=True))
        addon.dns_error(tflow.tdnsflow(err=True))

        client = tflow.tclient_conn()
        client.sni = "pinned.example.com"
        client.error = "client does not trust the proxy's certificate"
        addon.tls_failed_client(TlsData(conn=client, context=Context(client, tctx.options)))

        # TLS handshake, then closed without a request
        silent = tflow.tclient_conn()
        silent.id, silent.sni = "silent-conn", "pinned-okhttp.example.com"
        tls_established(addon, silent, tctx.options)
        addon.client_disconnected(silent)

        # TLS handshake followed by a normal request
        used = tflow.tflow(resp=True)
        used.client_conn.id = "used-conn"
        tls_established(addon, used.client_conn, tctx.options)
        addon.requestheaders(used)
        addon.response(used)
        addon.client_disconnected(used.client_conn)

        by_server = tflow.tclient_conn()
        by_server.id, by_server.sni = "server-closed", "server-side.example.com"
        tls_established(addon, by_server, tctx.options)
        addon.server_disconnected(
            ServerConnectionHookData(server=tflow.tserver_conn(), client=by_server)
        )

        open_at_end = tflow.tclient_conn()
        open_at_end.id, open_at_end.sni = "open-at-end", "still-open.example.com"
        tls_established(addon, open_at_end, tctx.options)

        before_done = out.read_text().splitlines()
        addon.done()
        after_done = out.read_text().splitlines()
    return [json.loads(line) for line in before_done], [json.loads(line) for line in after_done]


def test_record_types_in_order(output):
    recs, _ = output
    assert [r["type"] for r in recs] == [
        "http", "http", "http", "http", "websocket", "tcp", "udp", "dns", "dns",
        "tls_failed", "tls_no_request", "http", "tls_no_request",
    ]  # fmt: skip
    assert all("client_port" in r for r in recs)


def test_http_error_has_no_status(output):
    recs, _ = output
    assert recs[1]["error"] and recs[1]["status"] is None


def test_big_response_counted_not_stored(output):
    recs, _ = output
    assert recs[2]["streamed_bytes"] == 3000 and recs[2]["response_body"] == {}
    assert recs[3]["streamed_bytes"] is None and recs[3]["response_body"] != {}


def test_raw_and_dns(output):
    recs, _ = output
    assert recs[5]["body"] and recs[5]["server"]
    assert recs[7]["questions"] and recs[7]["answers"]
    assert recs[8]["error"] and recs[8]["answers"] == []


def test_tls_failures(output):
    recs, _ = output
    assert recs[9]["sni"] == "pinned.example.com" and recs[9]["side"] == "client"
    assert recs[10]["sni"] == "pinned-okhttp.example.com"
    assert recs[10]["closed"] >= recs[10]["time"]
    assert recs[12]["sni"] == "server-side.example.com" and recs[12]["closed"]
    # the connection that sent a request is not reported
    assert sum(r["type"] == "tls_no_request" for r in recs) == 2


def test_open_connection_reported_at_shutdown(output):
    _, after = output
    last = after[-1]
    assert last["type"] == "tls_no_request"
    assert last["sni"] == "still-open.example.com" and last["closed"] is None
