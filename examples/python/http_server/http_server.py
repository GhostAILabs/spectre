"""HTTP/1.1 echo server with keep-alive built with `spectre.Machine` + `Actor` (Python).

Proves:
- `Content-Length` and `Transfer-Encoding` never co-occur (prevents CL+TE request smuggling).
- Request bodies never exceed the declared `Content-Length` or server `max_body`.
- `200 OK` responses require a `Host` header, forbid `Transfer-Encoding`, and are only emitted
  when entering `WritingResponse`.
- Error (`400 Bad Request`) responses never leave keep-alive enabled.
- Protocol phase order is enforced (`forbid_transition`), every reachable state can reach
  `Closed` (`can_always_reach_terminal`), and `Closed` is immutable (`terminal_immutable`).
- State abstraction (`state_key`) classifies partial lines so split-line missing-`Host` bugs
  are caught without exploding on raw payload bytes.

Run:
    # Verify exhaustively + run live localhost TCP roundtrip tests
    PYTHONPATH=bindings/python/python python3 examples/python/http_server/http_server.py

    # Run as a standalone HTTP/1.1 TCP server (default 127.0.0.1:8080)
    PYTHONPATH=bindings/python/python python3 examples/python/http_server/http_server.py --serve
"""

from __future__ import annotations

import argparse
import asyncio
import os
import pathlib
import sys
from typing import Any

try:
    import spectre
except ImportError:
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "bindings/python/python"))
    import spectre

SERVER_MAX_BODY = 1024
MODEL_MAX_BODY = 4

ALL_PHASES = (
    "ReadingRequestLine",
    "ReadingHeaders",
    "ReadingBody",
    "WritingResponse",
    "Closed",
)


# ---------------------------------------------------------------------------
# State & Helpers
# ---------------------------------------------------------------------------


def make_conn() -> dict[str, Any]:
    return {
        "phase": "ReadingRequestLine",
        "buf": "",
        "host": None,
        "content_length": None,
        "transfer_encoding": None,
        "keep_alive": True,
        "body": "",
        "status": None,
        "response_body": "",
    }


def is_terminal(state: dict[str, Any]) -> bool:
    return state["phase"] == "Closed"


def _take_line(buf: str) -> tuple[str | None, str]:
    idx = buf.find("\r\n")
    if idx == -1:
        return None, buf
    return buf[:idx], buf[idx + 2 :]


def _bad_request() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    body = "bad request"
    return (
        {
            "phase": "WritingResponse",
            "buf": "",
            "host": None,
            "content_length": None,
            "transfer_encoding": None,
            "keep_alive": False,
            "body": "",
            "status": 400,
            "response_body": body,
        },
        [{"type": "SendResponse", "status": 400, "body": body, "close": True}],
    )


def _ok_response(
    body: str, host: str, keep_alive: bool
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    return (
        {
            "phase": "WritingResponse",
            "buf": "",
            "host": host,
            "content_length": None,
            "transfer_encoding": None,
            "keep_alive": keep_alive,
            "body": "",
            "status": 200,
            "response_body": body,
        },
        [{"type": "SendResponse", "status": 200, "body": body, "close": not keep_alive}],
    )


def _closed() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    return (
        {
            "phase": "Closed",
            "buf": "",
            "host": None,
            "content_length": None,
            "transfer_encoding": None,
            "keep_alive": False,
            "body": "",
            "status": None,
            "response_body": "",
        },
        [{"type": "CloseSocket"}],
    )


# ---------------------------------------------------------------------------
# Phase Transitions
# ---------------------------------------------------------------------------


def make_transitions(max_body: int) -> dict[str, Any]:
    def on_request_line(
        s: dict[str, Any], ev: dict[str, Any]
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if ev["type"] == "Eof":
            return _closed()
        if ev["type"] != "Bytes":
            return s, []

        buf = s["buf"] + ev["data"]
        line, rest = _take_line(buf)
        if line is None:
            return {**s, "buf": buf}, []

        parts = line.split(" ")
        valid = (
            len(parts) == 3
            and parts[0] in ("GET", "POST")
            and parts[1].startswith("/")
            and parts[2] == "HTTP/1.1"
        )
        if not valid:
            return _bad_request()

        headers_state = {
            **make_conn(),
            "phase": "ReadingHeaders",
        }
        if not rest:
            return headers_state, []
        return on_headers(headers_state, {"type": "Bytes", "data": rest})

    def on_headers(
        s: dict[str, Any], ev: dict[str, Any]
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if ev["type"] == "Eof":
            return _closed()
        if ev["type"] != "Bytes":
            return s, []

        buf = s["buf"] + ev["data"]
        host = s["host"]
        content_length = s["content_length"]
        transfer_encoding = s["transfer_encoding"]
        keep_alive = s["keep_alive"]

        while True:
            line, buf = _take_line(buf)
            if line is None:
                break
            if line == "":
                if host is None or transfer_encoding is not None:
                    return _bad_request()
                cl = content_length or 0
                if cl == 0:
                    if buf:
                        return _bad_request()
                    return _ok_response("ok", host, keep_alive)
                body_state = {
                    **make_conn(),
                    "phase": "ReadingBody",
                    "host": host,
                    "content_length": cl,
                    "keep_alive": keep_alive,
                }
                if not buf:
                    return body_state, []
                return on_body(body_state, {"type": "Bytes", "data": buf})

            if ":" not in line:
                return _bad_request()
            name, val = line.split(":", 1)
            lname = name.strip().lower()
            v = val.strip()

            if lname == "host":
                if not v:
                    return _bad_request()
                host = v
            elif lname == "content-length":
                if transfer_encoding is not None or content_length is not None:
                    return _bad_request()
                if not v.isdigit():
                    return _bad_request()
                n = int(v)
                if n > max_body:
                    return _bad_request()
                content_length = n
            elif lname == "transfer-encoding":
                if transfer_encoding is not None or content_length is not None:
                    return _bad_request()
                transfer_encoding = v
            elif lname == "connection":
                lv = v.lower()
                if lv == "close":
                    keep_alive = False
                elif lv == "keep-alive":
                    keep_alive = True

        return (
            {
                **s,
                "buf": buf,
                "host": host,
                "content_length": content_length,
                "transfer_encoding": transfer_encoding,
                "keep_alive": keep_alive,
            },
            [],
        )

    def on_body(
        s: dict[str, Any], ev: dict[str, Any]
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if ev["type"] == "Eof":
            return _closed()
        if ev["type"] != "Bytes":
            return s, []

        cl = s["content_length"]
        chunk = ev["data"]
        if len(s["body"]) + len(chunk) > cl:
            return _bad_request()
        body = s["body"] + chunk
        if len(body) == cl:
            return _ok_response(body, s["host"], s["keep_alive"])
        return {**s, "body": body}, []

    def on_writing_response(
        s: dict[str, Any], ev: dict[str, Any]
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if ev["type"] == "Eof":
            return _closed()
        if ev["type"] == "ResponseWritten":
            if s["keep_alive"]:
                return make_conn(), []
            return _closed()
        return s, []

    return {
        "ReadingRequestLine": on_request_line,
        "ReadingHeaders": on_headers,
        "ReadingBody": on_body,
        "WritingResponse": on_writing_response,
    }


# ---------------------------------------------------------------------------
# State Abstraction (`state_key`)
# ---------------------------------------------------------------------------


def _classify_request_line_buf(buf: str) -> tuple[Any, ...]:
    if not buf:
        return ("empty",)
    valid_prefix = (
        "GET /".startswith(buf)
        or "POST /".startswith(buf)
        or buf.startswith("GET /")
        or buf.startswith("POST /")
    )
    if valid_prefix and buf.count(" ") <= 2 and len(buf) <= 32:
        return ("req_prefix", buf)
    return ("invalid", buf.endswith("\r"))


def _classify_header_buf(buf: str, max_body: int) -> tuple[Any, ...]:
    if not buf:
        return ("empty",)
    if buf == "\r":
        return ("cr",)
    ends_with_cr = buf.endswith("\r")
    if ":" in buf:
        raw_name, raw_val = buf.split(":", 1)
        name = raw_name.strip().lower()
        val_no_cr = raw_val[:-1] if ends_with_cr else raw_val
        trimmed = val_no_cr.strip()
        if name == "host":
            return ("host", bool(trimmed), ends_with_cr)
        if name == "transfer-encoding":
            return ("te", ends_with_cr)
        if name == "connection":
            lv = trimmed.lower()
            if lv in ("close", "keep-alive"):
                return ("conn", lv, ends_with_cr)
            if "close".startswith(lv) or "keep-alive".startswith(lv):
                return ("conn_prefix", lv, ends_with_cr)
            return ("conn_other", ends_with_cr)
        if name == "content-length":
            if trimmed == "" or (trimmed.isdigit() and int(trimmed) <= max_body):
                return ("cl", trimmed, ends_with_cr)
            return ("invalid_cl", ends_with_cr)
        return ("other", ends_with_cr)

    lower = buf.lstrip().lower()
    if lower and any(
        hdr.startswith(lower)
        for hdr in ("host:", "content-length:", "transfer-encoding:", "connection:")
    ):
        return ("hdr_prefix", lower)
    return ("no_colon", ends_with_cr)


def make_state_key(max_body: int):
    def state_key(s: dict[str, Any]) -> tuple[Any, ...]:
        phase = s["phase"]
        if phase == "ReadingRequestLine":
            return (phase, _classify_request_line_buf(s["buf"]))
        if phase == "ReadingHeaders":
            return (
                phase,
                _classify_header_buf(s["buf"], max_body),
                s["host"] is not None,
                s["content_length"],
                s["transfer_encoding"] is not None,
                s["keep_alive"],
            )
        if phase == "ReadingBody":
            return (
                phase,
                s["content_length"],
                s["body"],
                s["keep_alive"],
            )
        if phase == "WritingResponse":
            return (
                phase,
                s["status"],
                s["keep_alive"],
                s["host"] is not None,
                len(s["response_body"]),
            )
        return (phase,)

    return state_key


# ---------------------------------------------------------------------------
# Verification Machine
# ---------------------------------------------------------------------------

EVENTS = [
    {"type": "Bytes", "data": "GET / HTTP/1.1\r\n"},
    {"type": "Bytes", "data": "POST / HTTP/1.1\r\n"},
    {"type": "Bytes", "data": "Host: example.com\r\n"},
    {"type": "Bytes", "data": "Connection: close\r\n"},
    {"type": "Bytes", "data": "Content-Length: 4\r\n"},
    {"type": "Bytes", "data": "Content-Length: 5\r\n"},
    {"type": "Bytes", "data": "Transfer-Encoding: chunked\r\n"},
    {"type": "Bytes", "data": "\r\n"},
    {"type": "Bytes", "data": "ab"},
    {"type": "Bytes", "data": "abcde"},
    {"type": "Bytes", "data": "bad\r\n"},
    {"type": "ResponseWritten"},
    {"type": "Eof"},
]


def _bounded_body(s: dict[str, Any], max_body: int) -> bool:
    cl = s["content_length"]
    if cl is not None and cl > max_body:
        return False
    if s["phase"] == "ReadingBody":
        return cl is not None and len(s["body"]) <= cl <= max_body
    if s["phase"] == "WritingResponse" and s["status"] == 200:
        return len(s["response_body"]) <= max_body
    return True


def _mandatory_host_and_no_te(
    prev: dict[str, Any], _ev: dict[str, Any], nxt: dict[str, Any], _fx: list[dict[str, Any]]
) -> bool:
    if nxt["phase"] == "Closed":
        return True
    if nxt["phase"] == "WritingResponse" and nxt["status"] == 400:
        return True
    return (
        nxt["host"] is not None
        and prev["transfer_encoding"] is None
        and nxt["transfer_encoding"] is None
    )


def make_model(
    max_body: int = MODEL_MAX_BODY,
    events=None,
    *,
    require_all_phases: bool = True,
) -> spectre.Machine:
    ev_list = EVENTS if events is None else events
    model = (
        spectre.Machine(
            make_conn(),
            transitions=make_transitions(max_body),
            events=lambda _s: ev_list,
            phase=lambda s: s["phase"],
            phases=ALL_PHASES,
            terminal=is_terminal,
            state_key=make_state_key(max_body),
        )
        .invariant(
            "request body never exceeds declared or maximum length",
            lambda s: _bounded_body(s, max_body),
        )
        .on_exit(
            "ReadingHeaders",
            "leaving ReadingHeaders requires Host and forbids Transfer-Encoding",
            _mandatory_host_and_no_te,
        )
        .never(
            "Content-Length and Transfer-Encoding never co-occur",
            lambda s: s["content_length"] is not None and s["transfer_encoding"] is not None,
        )
        .never(
            "keep-alive is never enabled on 400 error responses",
            lambda s: s["phase"] == "WritingResponse" and s["status"] == 400 and s["keep_alive"],
        )
        .forbid_transition("ReadingHeaders", "ReadingRequestLine")
        .forbid_transition("ReadingBody", "ReadingHeaders")
        .forbid_transition("ReadingBody", "ReadingRequestLine")
        .forbid_transition("WritingResponse", "ReadingHeaders")
        .forbid_transition("WritingResponse", "ReadingBody")
        .effect_requires(
            "responses are only emitted when entering WritingResponse",
            lambda fx: fx["type"] == "SendResponse",
            lambda old, _ev, nxt: old["phase"] != "WritingResponse"
            and nxt["phase"] == "WritingResponse",
        )
        .effect_requires(
            "200 OK requires Host and no Transfer-Encoding",
            lambda fx: fx["type"] == "SendResponse" and fx["status"] == 200,
            lambda _old, _ev, nxt: nxt["host"] is not None
            and nxt["transfer_encoding"] is None,
        )
        .terminal_immutable()
        .can_always_reach_terminal()
    )
    if require_all_phases:
        model = model.require_phases(ALL_PHASES)
    return model


def verify_split_line_detection() -> None:
    """Prove `state_key` preserves partial-line classification and catches split-line Host bugs."""
    split_events = [
        {"type": "Bytes", "data": "GET / HTTP/1.1\r\n"},
        {"type": "Bytes", "data": "Host: "},
        {"type": "Bytes", "data": "a\r\n"},
        {"type": "Bytes", "data": "\r"},
        {"type": "Bytes", "data": "\n"},
        {"type": "ResponseWritten"},
        {"type": "Eof"},
    ]

    # Real machine passes under split-line reads.
    ok_model = make_model(
        max_body=MODEL_MAX_BODY, events=split_events, require_all_phases=False
    )
    ok_report = ok_model.verify(max_states=10_000, fuzz=False)
    assert ok_report.ok and ok_report.exhaustive, ok_report.format_pretty()

    # Deliberately buggy machine that forgets the Host check when `\r\n` is split across two reads.
    real_transitions = make_transitions(MODEL_MAX_BODY)
    real_on_headers = real_transitions["ReadingHeaders"]

    def buggy_on_headers(s: dict[str, Any], ev: dict[str, Any]):
        if (
            ev["type"] == "Bytes"
            and s["buf"] == "\r"
            and ev["data"] == "\n"
            and s["content_length"] is None
            and s["transfer_encoding"] is None
        ):
            return (
                {
                    **make_conn(),
                    "phase": "WritingResponse",
                    "keep_alive": s["keep_alive"],
                    "status": 200,
                    "response_body": "ok",
                },
                [{"type": "SendResponse", "status": 200, "body": "ok", "close": not s["keep_alive"]}],
            )
        return real_on_headers(s, ev)

    buggy_model = spectre.Machine(
        make_conn(),
        transitions={**real_transitions, "ReadingHeaders": buggy_on_headers},
        events=lambda _s: split_events,
        phase=lambda s: s["phase"],
        phases=ALL_PHASES,
        terminal=is_terminal,
        state_key=make_state_key(MODEL_MAX_BODY),
    ).on_exit(
        "ReadingHeaders",
        "leaving ReadingHeaders requires Host and forbids Transfer-Encoding",
        _mandatory_host_and_no_te,
    )
    buggy_report = buggy_model.verify(max_states=10_000, fuzz=False)
    assert not buggy_report.ok, "buggy split-line machine must be caught by state_key"
    assert buggy_report.violation is not None
    assert (
        buggy_report.violation.rule
        == "leaving ReadingHeaders requires Host and forbids Transfer-Encoding"
    )


# ---------------------------------------------------------------------------
# Asyncio TCP Driver & Server
# ---------------------------------------------------------------------------


class HttpConnDriver:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer

    async def next_event(self, _state: dict[str, Any]) -> dict[str, Any]:
        try:
            chunk = await self._reader.read(512)
        except OSError:
            return {"type": "Eof"}
        if not chunk:
            return {"type": "Eof"}
        return {"type": "Bytes", "data": chunk.decode("latin-1")}

    async def handle(self, effect: dict[str, Any]) -> list[dict[str, Any]]:
        if effect["type"] == "SendResponse":
            status = effect["status"]
            reason = "OK" if status == 200 else "Bad Request"
            body_bytes = effect["body"].encode("latin-1")
            conn_hdr = "close" if effect["close"] else "keep-alive"
            head = (
                f"HTTP/1.1 {status} {reason}\r\n"
                f"Content-Length: {len(body_bytes)}\r\n"
                f"Connection: {conn_hdr}\r\n\r\n"
            ).encode("latin-1")
            try:
                self._writer.write(head + body_bytes)
                await self._writer.drain()
            except OSError:
                return [{"type": "Eof"}]
            return [{"type": "ResponseWritten"}]

        if effect["type"] == "CloseSocket":
            if not self._writer.is_closing():
                self._writer.close()
                try:
                    await self._writer.wait_closed()
                except OSError:
                    pass
            return []

        return []


async def start_http_server(
    host: str = "127.0.0.1", port: int = 0, max_body: int = SERVER_MAX_BODY
) -> asyncio.Server:
    server_model = make_model(max_body=max_body)

    async def handle_client(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await server_model.actor(HttpConnDriver(reader, writer))

    return await asyncio.start_server(handle_client, host, port)


# ---------------------------------------------------------------------------
# End-to-End Localhost TCP Roundtrip Test
# ---------------------------------------------------------------------------


async def _read_http_response(reader: asyncio.StreamReader) -> tuple[str, dict[str, str], str]:
    raw_head = await reader.readuntil(b"\r\n\r\n")
    lines = raw_head.decode("latin-1").split("\r\n")
    status_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    cl = int(headers.get("content-length", "0"))
    body = (await reader.readexactly(cl)).decode("latin-1") if cl > 0 else ""
    return status_line, headers, body


async def run_tcp_roundtrip_tests() -> None:
    server = await start_http_server("127.0.0.1", 0, max_body=SERVER_MAX_BODY)
    port = server.sockets[0].getsockname()[1]

    try:
        # 1. Keep-alive connection: GET / followed by fragmented POST /echo with Connection: close
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        await writer.drain()
        status, headers, body = await _read_http_response(reader)
        assert status == "HTTP/1.1 200 OK", status
        assert headers.get("connection") == "keep-alive", headers
        assert body == "ok", body

        # Second request on the SAME keep-alive connection, split across writes
        for chunk in (
            b"POST /echo HTTP/1.1\r\n",
            b"Host: localhost\r\n",
            b"Connection: close\r\n",
            b"Content-Length: 5\r\n\r",
            b"\nhe",
            b"llo",
        ):
            writer.write(chunk)
            await writer.drain()
        status, headers, body = await _read_http_response(reader)
        assert status == "HTTP/1.1 200 OK", status
        assert headers.get("connection") == "close", headers
        assert body == "hello", body
        assert await reader.read(1) == b"", "server should close socket after Connection: close"
        writer.close()
        await writer.wait_closed()

        # 2. Bad request (400): conflicting Content-Length + Transfer-Encoding
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(
            b"POST / HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: 2\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
        )
        await writer.drain()
        status, headers, body = await _read_http_response(reader)
        assert status == "HTTP/1.1 400 Bad Request", status
        assert headers.get("connection") == "close", headers
        assert body == "bad request", body
        assert await reader.read(1) == b"", "server should close socket after 400"
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()


async def main() -> None:
    parser = argparse.ArgumentParser(description="Verified HTTP/1.1 echo server (Python)")
    parser.add_argument("--serve", action="store_true", help="Run the TCP server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", "8080")),
        help="Bind port (default: $PORT or 8080)",
    )
    args = parser.parse_args()

    if args.serve:
        server = await start_http_server(args.host, args.port, max_body=SERVER_MAX_BODY)
        addr = server.sockets[0].getsockname()
        print(f"HTTP/1.1 server listening on http://{addr[0]}:{addr[1]}")
        async with server:
            await server.serve_forever()
        return

    report = make_model(MODEL_MAX_BODY).verify(10_000).assert_ok()
    assert report.exhaustive, "expected exhaustive verification modulo state_key"
    assert report.phases_reached == len(ALL_PHASES)
    print(f"PASS [HTTP Server]: {report.format_compact()}")

    verify_split_line_detection()
    print("PASS [Split-Line Bug Detection]: buggy missing-Host handler caught under state_key")

    await run_tcp_roundtrip_tests()
    print("PASS [TCP Roundtrip]: GET + keep-alive + fragmented POST + 400 CL/TE rejection")


if __name__ == "__main__":
    asyncio.run(main())
