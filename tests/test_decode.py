import base64
import gzip
import json
import random
import struct
import zlib

import pytest

import decode

CANARY = "zebra7391"


def pb_varint(n):
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def pb_field(num, value):
    if isinstance(value, int):
        return pb_varint(num << 3) + pb_varint(value)
    return pb_varint(num << 3 | 2) + pb_varint(len(value)) + value


def pb_fixed64(num, raw):
    return pb_varint(num << 3 | 1) + raw


def h2_frame(kind, flags, stream, payload):
    return (
        len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload
    )


def http(body, url="https://t.example/api", headers=None):
    if isinstance(body, str):
        body = body.encode()
    try:
        stored = {"text": body.decode("utf-8")}
    except UnicodeDecodeError:
        stored = {"base64": base64.b64encode(body).decode()}
    return {"type": "http", "url": url, "request_headers": headers or {}, "request_body": stored}


def tap(text=None, raw=None):
    body = {"text": text} if raw is None else {"base64": base64.b64encode(raw).decode()}
    return {"type": "tap", "from_client": True, "body": body}


def b64(data):
    return base64.b64encode(data).decode()


def found(rec, value, via_contains=""):
    return [
        (w, p, v, via)
        for w, p, v, via in decode.record_fields(rec)
        if str(v) == str(value) and via_contains in via
    ]


event = json.dumps({"event": "message_sent", "properties": {"message_length": 173, "text": CANARY}})
message = pb_field(1, b"chat") + pb_field(2, pb_field(1, CANARY.encode()) + pb_field(2, 173))
# A Firebase Analytics event parameter: name in field 1, numbers as a double in field 5.
firebase = pb_field(2, pb_field(1, b"message_length") + pb_fixed64(5, struct.pack("<d", 45.0)))
grpc = b"\x00" + len(message).to_bytes(4, "big") + message
grpc_gzip = b"\x01" + len(gzip.compress(message)).to_bytes(4, "big") + gzip.compress(message)
h2 = (
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    + h2_frame(4, 0, 0, b"\x00\x03\x00\x00\x00\x64")  # SETTINGS
    + h2_frame(1, 4, 3, b"\x82\x86\x84\x41\x8a\xa0\xe4\x1d\x13\x9d\x09")  # HEADERS
    + h2_frame(0, 0, 3, message[:10])  # DATA
    + h2_frame(0, 0x9, 3, bytes([4]) + message[10:] + b"\x00" * 4)  # DATA, padded, END_STREAM
)
http1 = (
    "POST /batch HTTP/1.1\r\nHost: t.example\r\nContent-Type: application/json\r\n\r\n"
    + json.dumps({"d": b64(gzip.compress(event.encode()))})
)
a, b = event[:20], event[20:]
chunked = (
    "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
    f"{len(a):x}\r\n{a}\r\n{len(b):x}\r\n{b}\r\n0\r\n\r\n"
)

CASES = {
    "plain json": (http(event), CANARY, "json"),
    "json number": (http(event), 173, "json"),
    "gzip json": (http(gzip.compress(event.encode())), CANARY, "gzip>json"),
    "zlib json": (http(zlib.compress(event.encode())), CANARY, "zlib>json"),
    "base64 in json": (http(json.dumps({"d": b64(event.encode())})), CANARY, "json>base64>json"),
    "base64(gzip) in json": (
        http(json.dumps({"d": b64(gzip.compress(event.encode()))})),
        CANARY,
        "base64>gzip>json",
    ),
    "urlsafe base64": (
        http(json.dumps({"d": base64.urlsafe_b64encode(b"\xfb\xff" + message).decode()})),
        CANARY,
        "",
    ),
    "json in a string": (http(json.dumps({"payload": event})), CANARY, "json>string>json"),
    "ndjson": (http('{"a":1}\n' + event + "\n"), CANARY, "ndjson"),
    "form body": (http(f"q={CANARY}&n=173"), CANARY, "form"),
    "query string": (
        http("", url=f"https://t.example/log?msg=hi%20{CANARY}&len=173"),
        f"hi {CANARY}",
        "form",
    ),
    "header": (http("", headers={"x-prompt": CANARY}), CANARY, ""),
    "protobuf": (http(message), CANARY, "protobuf"),
    "protobuf number": (http(message), 173, "protobuf"),
    "protobuf double": (http(firebase), 45.0, "protobuf"),
    "grpc frame": (http(grpc), CANARY, "grpc>protobuf"),
    "grpc gzip frame": (http(grpc_gzip), CANARY, "grpc>protobuf"),
    "base64 protobuf": (http(json.dumps({"ext": b64(message)})), CANARY, "base64>protobuf"),
    "utf16 in binary": (
        http(b"\x89\x00\xff" + CANARY.encode("utf-16-le") + b"\x00\xfe\x01"),
        CANARY,
        "utf16",
    ),
    "utf16-be in binary": (
        http(b"\x89\xff" + CANARY.encode("utf-16-be") + b"\xfe\x01"),
        CANARY,
        "utf16",
    ),
    "ascii in binary": (
        http(b"\x89\x00\xff\xfe" + CANARY.encode() + b"\x00\xfe\x81"),
        CANARY,
        "strings",
    ),
    "websocket from device": (
        {
            "type": "websocket",
            "url": "wss://t.example",
            "from_client": True,
            "body": {"text": event},
        },
        CANARY,
        "json",
    ),
    "raw tcp from device": (
        {
            "type": "tcp",
            "server": "1.2.3.4:1883",
            "from_client": True,
            "body": {"base64": b64(b"\x30\x10" + CANARY.encode())},
        },
        CANARY,
        "strings",
    ),
    "dns question": (
        {"type": "dns", "questions": [{"name": f"{CANARY}.evil.example", "type": "A"}]},
        f"{CANARY}.evil.example",
        "",
    ),
    "http1 request in a tap": (tap(http1), CANARY, "http1>json>base64>gzip>json"),
    "http1 chunked body": (tap(chunked), CANARY, "http1>json"),
    "http2 DATA frames": (tap(raw=h2), CANARY, "http2>protobuf"),
}


@pytest.mark.parametrize("name", CASES)
def test_canary_found(name):
    rec, value, via = CASES[name]
    assert found(rec, value, via)


@pytest.mark.parametrize(
    "token",
    [
        "eJF2pNJ9COmBAYv55nd5Sw",
        "phc_rtr3chcxrGDVdDyH9ocCmwjC79FFAmmevWycVd5G7wb8",
        "01a1f995-c77e-7319-b2a6-39c1246edc9d",
    ],
)
def test_id_stays_one_field(token):
    fields = decode.record_fields(http(json.dumps({"id": token})))
    assert [v for w, _, v, _ in fields if w == "request"] == [token]


@pytest.mark.parametrize("number", [1796348765000, 0x9C547B5ED466B580])
def test_fixed64_id_stays_an_integer(number):
    message = pb_field(1, b"id") + pb_fixed64(2, number.to_bytes(8, "little"))
    assert decode.protobuf(message)[1] == (2, 1, number)


def test_server_message_is_a_response():
    rec = {
        "type": "websocket",
        "url": "wss://t.example",
        "from_client": False,
        "body": {"text": event},
    }
    assert found(rec, CANARY) == []
    assert any(w == "response" for w, *_ in decode.record_fields(rec, responses=True))


def test_random_bytes_are_not_http2():
    rng = random.Random(7)
    noise = [bytes(rng.randrange(256) for _ in range(rng.randrange(9, 200))) for _ in range(300)]
    assert not any(decode.http2_frames(b) for b in noise)


def test_zstd_reported():
    fields = decode.record_fields(http(b"\x28\xb5\x2f\xfd" + b"\x00" * 20))
    assert any("zstd" in str(v) for _, _, v, _ in fields)
