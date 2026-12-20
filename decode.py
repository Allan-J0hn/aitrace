"""Decode captured records into flat (where, path, value, via) fields.

Unwraps HTTP/1 and HTTP/2, gRPC, gzip/zlib, JSON, form data, base64 and protobuf; other binary
falls back to printable strings.

    venv/bin/python decode.py RUN_DIR/flows.jsonl [--responses]
"""

import base64
import binascii
import json
import re
import struct
import sys
import zlib
from urllib.parse import parse_qsl, unquote, urlsplit

MAX_DEPTH = 12
B64 = re.compile(r"^[A-Za-z0-9+/_-]{16,}={0,2}$")
FORM = re.compile(r"^[^\s=&]+=[^\s&]*(&[^\s=&]+=[^\s&]*)*$")
HTTP1 = re.compile(rb"^(?:[A-Z]+ \S+ HTTP/1\.[01]|HTTP/1\.[01] \d{3}[^\r\n]*)\r?\n")
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def http1(data, path, via, out, depth):
    head, sep, rest = data.partition(b"\r\n\r\n")
    if not sep:
        head, sep, rest = data.partition(b"\n\n")
    lines = head.decode("latin-1").splitlines()
    out.append((f"{path}.start_line", lines[0], ">".join(via + ["http1"])))
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
        decode_string(
            value.strip(), f"{path}.headers.{name.strip().lower()}", via + ["http1"], out, depth + 1
        )
    if "chunked" in headers.get("transfer-encoding", "").lower():
        rest = dechunk(rest)
    decode_bytes(rest, f"{path}.body", via + ["http1"], out, depth + 1)


def dechunk(data):
    out, i = b"", 0
    while i < len(data):
        line_end = data.find(b"\r\n", i)
        if line_end < 0:
            break
        try:
            size = int(data[i:line_end].split(b";")[0], 16)
        except ValueError:
            return data
        if size == 0:
            break
        out += data[line_end + 2 : line_end + 2 + size]
        i = line_end + 2 + size + 2
    return out


def http2_frames(data):
    # Strict on purpose: the frames must fill the whole buffer, otherwise random binary would pass.
    i = len(H2_PREFACE) if data.startswith(H2_PREFACE) else 0
    frames = []
    while i < len(data):
        if len(data) - i < 9:
            return None
        length = int.from_bytes(data[i : i + 3], "big")
        kind, flags = data[i + 3], data[i + 4]
        stream = int.from_bytes(data[i + 5 : i + 9], "big") & 0x7FFFFFFF
        if kind > 9 or i + 9 + length > len(data):
            return None
        frames.append((kind, flags, stream, data[i + 9 : i + 9 + length]))
        i += 9 + length
    if not frames or not (data.startswith(H2_PREFACE) or any(k in (0, 1) for k, _, _, _ in frames)):
        return None
    return frames


def http2(frames, path, via, out, depth):
    streams = {}
    for kind, flags, stream, payload in frames:
        if kind == 0:  # DATA
            if flags & 0x8 and payload:  # padded
                payload = payload[1 : len(payload) - payload[0]]
            streams[stream] = streams.get(stream, b"") + payload
        elif kind == 1:  # HEADERS: HPACK-compressed, not decoded
            out.append(
                (
                    f"{path}.stream{stream}.headers",
                    f"<http2 headers, {len(payload)} bytes>",
                    ">".join(via + ["http2"]),
                )
            )
    for stream, body in streams.items():
        decode_bytes(body, f"{path}.stream{stream}", via + ["http2"], out, depth + 1)


def varint(buf, i):
    value = shift = 0
    while i < len(buf):
        b = buf[i]
        i += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, i
        shift += 7
        if shift > 63:
            break
    raise ValueError("bad varint")


def fixed64(raw):
    """A double when the 8 bytes read as a plausible one (Firebase stores numbers so), else an int."""
    if len(raw) < 8:
        return None
    number = struct.unpack("<d", raw)[0]
    if number == 0 or 1e-6 <= abs(number) <= 1e15:
        return number
    return int.from_bytes(raw, "little")


def protobuf(buf):
    """Schema-less parse: [(field, wiretype, value)], or None if buf isn't a protobuf message."""
    fields, i = [], 0
    try:
        while i < len(buf):
            key, i = varint(buf, i)
            field, wire = key >> 3, key & 7
            if field == 0 or field > 536870911:
                return None
            if wire == 0:
                value, i = varint(buf, i)
            elif wire == 1:
                value, i = fixed64(buf[i : i + 8]), i + 8
            elif wire == 5:
                value, i = int.from_bytes(buf[i : i + 4], "little"), i + 4
            elif wire == 2:
                size, i = varint(buf, i)
                value, i = buf[i : i + size], i + size
            else:
                return None
            if i > len(buf):
                return None
            fields.append((field, wire, value))
    except ValueError:
        return None
    return fields or None


def printable(s):
    return s and sum(c.isprintable() or c in "\r\n\t" for c in s) / len(s) > 0.95


def strings(data):
    """Like `strings`, also for UTF-16 in both byte orders."""
    ascii_runs = [m.decode() for m in re.findall(rb"[ -~]{4,}", data)]
    utf16_runs = [m.decode("utf-16-le") for m in re.findall(rb"(?:[ -~]\x00){4,}", data)]
    utf16_runs += [m.decode("utf-16-be") for m in re.findall(rb"(?:\x00[ -~]){4,}", data)]
    return ascii_runs, utf16_runs


def decode_bytes(data, path, via, out, depth=0):
    if not data or depth > MAX_DEPTH:
        return
    if HTTP1.match(data):
        return http1(data, path, via, out, depth)
    frames = http2_frames(data)
    if frames:
        return http2(frames, path, via, out, depth)
    if len(data) >= 5 and data[0] in (0, 1) and int.from_bytes(data[1:5], "big") == len(data) - 5:
        payload = data[5:]
        if data[0] == 1:
            payload = zlib.decompress(payload, 47)
        return decode_bytes(payload, path, via + ["grpc"], out, depth + 1)
    if data[:2] == b"\x1f\x8b" or data[:1] == b"\x78":
        try:
            kind = "gzip" if data[:2] == b"\x1f\x8b" else "zlib"
            return decode_bytes(zlib.decompress(data, 47), path, via + [kind], out, depth + 1)
        except zlib.error:
            pass
    if data[:4] == b"\x28\xb5\x2f\xfd":
        out.append((path, f"<zstd, {len(data)} bytes, not decoded>", ">".join(via + ["zstd"])))
        return
    try:
        text = data.decode("utf-8")
        if printable(text):
            return decode_text(text, path, via, out, depth)
    except UnicodeDecodeError:
        pass
    message = protobuf(data)
    if message:
        return decode_protobuf(message, path, via + ["protobuf"], out, depth)
    ascii_runs, utf16_runs = strings(data)
    out.append((path, f"<binary, {len(data)} bytes>", ">".join(via)))
    for kind, runs in (("strings", ascii_runs), ("utf16", utf16_runs)):
        for n, run in enumerate(runs):
            out.append((f"{path}~{kind}[{n}]", run, ">".join(via + [kind])))


def decode_protobuf(message, path, via, out, depth):
    for field, wire, value in message:
        where = f"{path}.#{field}"
        if wire != 2:
            out.append((where, value, ">".join(via)))
            continue
        inner = protobuf(value)
        nested = []
        if inner:
            decode_protobuf(inner, where, via, nested, depth + 1)
            if not any(isinstance(v, str) and not v.startswith("<") for _, v, _ in nested):
                nested = []  # no readable field: probably not a message
        try:
            text = value.decode("utf-8")
            if printable(text):
                decode_string(text, where, via, out, depth + 1)
                out.extend(nested)
                continue
        except UnicodeDecodeError:
            pass
        if nested:
            out.extend(nested)
        else:
            decode_bytes(value, where, via, out, depth + 1)


def decode_text(text, path, via, out, depth):
    stripped = text.strip()
    if stripped[:1] in "{[":
        try:
            return walk_json(json.loads(stripped), path, via + ["json"], out, depth)
        except ValueError:
            lines = [l for l in stripped.splitlines() if l.strip()]
            try:
                docs = [json.loads(l) for l in lines]
                for n, doc in enumerate(docs):  # newline-delimited JSON
                    walk_json(doc, f"{path}[{n}]", via + ["ndjson"], out, depth)
                return
            except ValueError:
                pass
    if FORM.match(stripped):
        for key, value in parse_qsl(stripped, keep_blank_values=True):
            decode_string(value, f"{path}.{key}", via + ["form"], out, depth + 1)
        return
    decode_string(text, path, via, out, depth)


def walk_json(obj, path, via, out, depth):
    if isinstance(obj, dict):
        for key, value in obj.items():
            walk_json(value, f"{path}.{key}", via, out, depth)
    elif isinstance(obj, list):
        for n, value in enumerate(obj):
            walk_json(value, f"{path}[{n}]", via, out, depth)
    elif isinstance(obj, str):
        decode_string(obj, path, via, out, depth + 1)
    else:
        out.append((path, obj, ">".join(via)))


def decode_string(s, path, via, out, depth):
    out.append((path, s, ">".join(via)))
    if depth > MAX_DEPTH:
        return
    if "%" in s and unquote(s) != s:
        out.append((path, unquote(s), ">".join(via + ["percent"])))
    stripped = s.strip()
    if stripped[:1] in "{[":
        decode_text(stripped, path, via + ["string"], out, depth + 1)
    elif B64.match(stripped):
        try:
            raw = base64.b64decode(
                stripped + "=" * (-len(stripped) % 4), altchars=b"-_", validate=False
            )
        except (binascii.Error, ValueError):
            return
        found = []
        decode_bytes(raw, path, via + ["base64"], found, depth + 1)
        skip = len(via) + 1
        # Random tokens also decode as base64; short printable runs in them are noise.
        found = [
            (p, v, vv)
            for p, v, vv in found
            if not set(vv.split(">")[skip:]) & {"strings", "utf16"} or len(v) >= 6
        ]
        if revealing(found, skip):
            out.extend(found)


STRUCTURE = {"json", "ndjson", "form", "gzip", "zlib", "grpc"}


def revealing(found, skip):
    """True if base64-decoding gave real content (structure or readable text), not noise."""
    for _, value, via in found:
        layers = set(via.split(">")[skip:])
        if layers & STRUCTURE:
            return True
        if "protobuf" in layers and isinstance(value, str) and not value.startswith("<"):
            return True
        if (
            not layers & {"protobuf", "strings", "utf16"}
            and isinstance(value, str)
            and not value.startswith("<")
        ):
            return True
        if layers & {"strings", "utf16"} and len(value) >= 6:
            return True
    return False


def record_bytes(body):
    if not body:
        return b""
    if "base64" in body:
        return base64.b64decode(body["base64"])
    return body.get("text", "").encode("utf-8")


def record_fields(rec, responses=False):
    fields = []

    def add(where, collected):
        fields.extend((where, p, v, via) for p, v, via in collected)

    if rec.get("url"):
        parts = urlsplit(rec["url"])
        collected = []
        decode_string(parts.path, "path", [], collected, 0)
        if parts.query:
            decode_text(parts.query, "query", [], collected, 0)
        add("url", collected)
    for name, value in (rec.get("request_headers") or {}).items():
        collected = []
        decode_string(value, name, [], collected, 0)
        add("header", collected)
    if rec.get("type") == "http":
        sent, received = rec.get("request_body"), rec.get("response_body")
    elif rec.get("from_client"):
        sent, received = rec.get("body"), None
    else:
        sent, received = None, rec.get("body")
    for where, body in (("request", sent), ("response", received if responses else None)):
        if body:
            collected = []
            decode_bytes(record_bytes(body), "body", [], collected)
            add(where, collected)
    for q in rec.get("questions") or []:
        fields.append(("dns", "question", q.get("name"), ""))
    if rec.get("type") == "tls_failed":
        fields.append(("tls", "sni", rec.get("sni"), ""))
    return fields


def load(path):
    """Records from flows.jsonl, or from an older flows.json (a single list)."""
    with open(path) as f:
        if path.endswith(".json"):
            return json.load(f)
        return [json.loads(line) for line in f if line.strip()]


if __name__ == "__main__":
    for rec in load(sys.argv[1]):
        label = rec.get("url") or rec.get("server") or ""
        print(f"\n## {rec.get('type')} {rec.get('method', '')} {label}"[:160])
        for where, path, value, via in record_fields(rec, responses="--responses" in sys.argv):
            if where != "header":
                print(f"  {where:8} {path} = {str(value)[:100]!s}   [{via}]")
