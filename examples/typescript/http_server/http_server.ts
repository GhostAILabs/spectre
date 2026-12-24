/**
 * HTTP/1.1 echo server with keep-alive built with `Machine` + `Actor` (TypeScript).
 *
 * Proves:
 * - `Content-Length` and `Transfer-Encoding` never co-occur (prevents CL+TE request smuggling).
 * - Request bodies never exceed the declared `Content-Length` or server `maxBody`.
 * - `200 OK` responses require a `Host` header, forbid `Transfer-Encoding`, and are only emitted
 *   when entering `WritingResponse`.
 * - Error (`400 Bad Request`) responses never leave keep-alive enabled.
 * - Protocol phase order is enforced (`forbidTransition`), every reachable state can reach
 *   `Closed` (`canAlwaysReachTerminal`), and `Closed` is immutable (`terminalImmutable`).
 * - State abstraction (`stateKey`) classifies partial lines so split-line missing-`Host` bugs
 *   are caught without exploding on raw payload bytes.
 *
 * Run:
 *   # Verify exhaustively + run live localhost TCP roundtrip tests
 *   bun examples/typescript/http_server/http_server.ts
 *
 *   # Run as a standalone HTTP/1.1 TCP server (default 127.0.0.1:8080)
 *   bun examples/typescript/http_server/http_server.ts --serve
 */

import assert from "node:assert/strict";
import net from "node:net";
import {
  Machine,
  type Driver,
  type PhaseTransitions,
} from "../../../bindings/typescript";

const SERVER_MAX_BODY = 1024;
const MODEL_MAX_BODY = 4;

type HttpPhase =
  | "ReadingRequestLine"
  | "ReadingHeaders"
  | "ReadingBody"
  | "WritingResponse"
  | "Closed";

const ALL_PHASES: readonly HttpPhase[] = [
  "ReadingRequestLine",
  "ReadingHeaders",
  "ReadingBody",
  "WritingResponse",
  "Closed",
];

interface HttpState {
  phase: HttpPhase;
  buf: string;
  host: string | null;
  contentLength: number | null;
  transferEncoding: string | null;
  keepAlive: boolean;
  body: string;
  status: number | null;
  responseBody: string;
}

type HttpEvent =
  | { type: "Bytes"; data: string }
  | { type: "ResponseWritten" }
  | { type: "Eof" };

type HttpEffect =
  | { type: "SendResponse"; status: number; body: string; close: boolean }
  | { type: "CloseSocket" };

// ---------------------------------------------------------------------------
// State & Helpers
// ---------------------------------------------------------------------------

function makeConn(): HttpState {
  return {
    phase: "ReadingRequestLine",
    buf: "",
    host: null,
    contentLength: null,
    transferEncoding: null,
    keepAlive: true,
    body: "",
    status: null,
    responseBody: "",
  };
}

const isTerminal = (s: HttpState): boolean => s.phase === "Closed";

function takeLine(buf: string): [string | null, string] {
  const idx = buf.indexOf("\r\n");
  if (idx === -1) return [null, buf];
  return [buf.slice(0, idx), buf.slice(idx + 2)];
}

function badRequest(): [HttpState, HttpEffect[]] {
  const body = "bad request";
  return [
    {
      phase: "WritingResponse",
      buf: "",
      host: null,
      contentLength: null,
      transferEncoding: null,
      keepAlive: false,
      body: "",
      status: 400,
      responseBody: body,
    },
    [{ type: "SendResponse", status: 400, body, close: true }],
  ];
}

function okResponse(
  body: string,
  host: string,
  keepAlive: boolean
): [HttpState, HttpEffect[]] {
  return [
    {
      phase: "WritingResponse",
      buf: "",
      host,
      contentLength: null,
      transferEncoding: null,
      keepAlive,
      body: "",
      status: 200,
      responseBody: body,
    },
    [{ type: "SendResponse", status: 200, body, close: !keepAlive }],
  ];
}

function closedState(): [HttpState, HttpEffect[]] {
  return [
    {
      phase: "Closed",
      buf: "",
      host: null,
      contentLength: null,
      transferEncoding: null,
      keepAlive: false,
      body: "",
      status: null,
      responseBody: "",
    },
    [{ type: "CloseSocket" }],
  ];
}

// ---------------------------------------------------------------------------
// Phase Transitions
// ---------------------------------------------------------------------------

function makeTransitions(
  maxBody: number
): PhaseTransitions<HttpState, HttpEvent, HttpEffect, undefined, HttpPhase> {
  const onBody = (s: HttpState, ev: HttpEvent): [HttpState, HttpEffect[]] => {
    if (ev.type === "Eof") return closedState();
    if (ev.type !== "Bytes") return [s, []];

    const cl = s.contentLength!;
    if (s.body.length + ev.data.length > cl) return badRequest();
    const body = s.body + ev.data;
    if (body.length === cl) return okResponse(body, s.host!, s.keepAlive);
    return [{ ...s, body }, []];
  };

  const onHeaders = (
    s: HttpState,
    ev: HttpEvent
  ): [HttpState, HttpEffect[]] => {
    if (ev.type === "Eof") return closedState();
    if (ev.type !== "Bytes") return [s, []];

    let buf = s.buf + ev.data;
    let host = s.host;
    let contentLength = s.contentLength;
    let transferEncoding = s.transferEncoding;
    let keepAlive = s.keepAlive;

    while (true) {
      const [line, rest] = takeLine(buf);
      if (line === null) break;
      buf = rest;

      if (line === "") {
        if (host === null || transferEncoding !== null) return badRequest();
        const cl = contentLength ?? 0;
        if (cl === 0) {
          if (buf.length > 0) return badRequest();
          return okResponse("ok", host, keepAlive);
        }
        const bodyState: HttpState = {
          ...makeConn(),
          phase: "ReadingBody",
          host,
          contentLength: cl,
          keepAlive,
        };
        if (buf.length === 0) return [bodyState, []];
        return onBody(bodyState, { type: "Bytes", data: buf });
      }

      const colon = line.indexOf(":");
      if (colon === -1) return badRequest();
      const lname = line.slice(0, colon).trim().toLowerCase();
      const v = line.slice(colon + 1).trim();

      if (lname === "host") {
        if (!v) return badRequest();
        host = v;
      } else if (lname === "content-length") {
        if (transferEncoding !== null || contentLength !== null) {
          return badRequest();
        }
        if (!/^\d+$/.test(v)) return badRequest();
        const n = Number(v);
        if (!Number.isSafeInteger(n) || n > maxBody) return badRequest();
        contentLength = n;
      } else if (lname === "transfer-encoding") {
        if (transferEncoding !== null || contentLength !== null) {
          return badRequest();
        }
        transferEncoding = v;
      } else if (lname === "connection") {
        const lv = v.toLowerCase();
        if (lv === "close") keepAlive = false;
        else if (lv === "keep-alive") keepAlive = true;
      }
    }

    return [
      { ...s, buf, host, contentLength, transferEncoding, keepAlive },
      [],
    ];
  };

  const onRequestLine = (
    s: HttpState,
    ev: HttpEvent
  ): [HttpState, HttpEffect[]] => {
    if (ev.type === "Eof") return closedState();
    if (ev.type !== "Bytes") return [s, []];

    const buf = s.buf + ev.data;
    const [line, rest] = takeLine(buf);
    if (line === null) return [{ ...s, buf }, []];

    const parts = line.split(" ");
    const valid =
      parts.length === 3 &&
      (parts[0] === "GET" || parts[0] === "POST") &&
      parts[1]!.startsWith("/") &&
      parts[2] === "HTTP/1.1";
    if (!valid) return badRequest();

    const headersState: HttpState = { ...makeConn(), phase: "ReadingHeaders" };
    if (rest.length === 0) return [headersState, []];
    return onHeaders(headersState, { type: "Bytes", data: rest });
  };

  const onWritingResponse = (
    s: HttpState,
    ev: HttpEvent
  ): [HttpState, HttpEffect[]] => {
    if (ev.type === "Eof") return closedState();
    if (ev.type === "ResponseWritten") {
      return s.keepAlive ? [makeConn(), []] : closedState();
    }
    return [s, []];
  };

  return {
    ReadingRequestLine: onRequestLine,
    ReadingHeaders: onHeaders,
    ReadingBody: onBody,
    WritingResponse: onWritingResponse,
  };
}

// ---------------------------------------------------------------------------
// State Abstraction (`stateKey`)
// ---------------------------------------------------------------------------

function classifyRequestLineBuf(buf: string): unknown {
  if (buf.length === 0) return ["empty"];
  const validPrefix =
    "GET /".startsWith(buf) ||
    "POST /".startsWith(buf) ||
    buf.startsWith("GET /") ||
    buf.startsWith("POST /");
  const spaces = buf.split(" ").length - 1;
  if (validPrefix && spaces <= 2 && buf.length <= 32) {
    return ["req_prefix", buf];
  }
  return ["invalid", buf.endsWith("\r")];
}

function classifyHeaderBuf(buf: string, maxBody: number): unknown {
  if (buf.length === 0) return ["empty"];
  if (buf === "\r") return ["cr"];
  const endsWithCr = buf.endsWith("\r");
  const colon = buf.indexOf(":");
  if (colon !== -1) {
    const name = buf.slice(0, colon).trim().toLowerCase();
    const rawVal = buf.slice(colon + 1);
    const valNoCr = endsWithCr ? rawVal.slice(0, -1) : rawVal;
    const trimmed = valNoCr.trim();
    if (name === "host") return ["host", trimmed.length > 0, endsWithCr];
    if (name === "transfer-encoding") return ["te", endsWithCr];
    if (name === "connection") {
      const lv = trimmed.toLowerCase();
      if (lv === "close" || lv === "keep-alive") {
        return ["conn", lv, endsWithCr];
      }
      if ("close".startsWith(lv) || "keep-alive".startsWith(lv)) {
        return ["conn_prefix", lv, endsWithCr];
      }
      return ["conn_other", endsWithCr];
    }
    if (name === "content-length") {
      if (
        trimmed === "" ||
        (/^\d+$/.test(trimmed) && Number(trimmed) <= maxBody)
      ) {
        return ["cl", trimmed, endsWithCr];
      }
      return ["invalid_cl", endsWithCr];
    }
    return ["other", endsWithCr];
  }

  const lower = buf.trimStart().toLowerCase();
  if (
    lower.length > 0 &&
    ["host:", "content-length:", "transfer-encoding:", "connection:"].some(
      (hdr) => hdr.startsWith(lower)
    )
  ) {
    return ["hdr_prefix", lower];
  }
  return ["no_colon", endsWithCr];
}

function makeStateKey(maxBody: number): (s: HttpState) => unknown {
  return (s: HttpState) => {
    switch (s.phase) {
      case "ReadingRequestLine":
        return [s.phase, classifyRequestLineBuf(s.buf)];
      case "ReadingHeaders":
        return [
          s.phase,
          classifyHeaderBuf(s.buf, maxBody),
          s.host !== null,
          s.contentLength,
          s.transferEncoding !== null,
          s.keepAlive,
        ];
      case "ReadingBody":
        return [s.phase, s.contentLength, s.body, s.keepAlive];
      case "WritingResponse":
        return [
          s.phase,
          s.status,
          s.keepAlive,
          s.host !== null,
          s.responseBody.length,
        ];
      case "Closed":
        return [s.phase];
    }
  };
}

// ---------------------------------------------------------------------------
// Verification Machine
// ---------------------------------------------------------------------------

const EVENTS: HttpEvent[] = [
  { type: "Bytes", data: "GET / HTTP/1.1\r\n" },
  { type: "Bytes", data: "POST / HTTP/1.1\r\n" },
  { type: "Bytes", data: "Host: example.com\r\n" },
  { type: "Bytes", data: "Connection: close\r\n" },
  { type: "Bytes", data: "Content-Length: 4\r\n" },
  { type: "Bytes", data: "Content-Length: 5\r\n" },
  { type: "Bytes", data: "Transfer-Encoding: chunked\r\n" },
  { type: "Bytes", data: "\r\n" },
  { type: "Bytes", data: "ab" },
  { type: "Bytes", data: "abcde" },
  { type: "Bytes", data: "bad\r\n" },
  { type: "ResponseWritten" },
  { type: "Eof" },
];

function boundedBody(s: HttpState, maxBody: number): boolean {
  if (s.contentLength !== null && s.contentLength > maxBody) return false;
  if (s.phase === "ReadingBody") {
    return (
      s.contentLength !== null &&
      s.body.length <= s.contentLength &&
      s.contentLength <= maxBody
    );
  }
  if (s.phase === "WritingResponse" && s.status === 200) {
    return s.responseBody.length <= maxBody;
  }
  return true;
}

function mandatoryHostAndNoTe(
  prev: HttpState,
  _ev: HttpEvent,
  next: HttpState
): boolean {
  if (next.phase === "Closed") return true;
  if (next.phase === "WritingResponse" && next.status === 400) return true;
  return (
    next.host !== null &&
    prev.transferEncoding === null &&
    next.transferEncoding === null
  );
}

function makeModel(
  maxBody = MODEL_MAX_BODY,
  events: readonly HttpEvent[] = EVENTS,
  requiredPhases: readonly HttpPhase[] = ALL_PHASES
): Machine<HttpState, HttpEvent, HttpEffect, undefined, HttpPhase> {
  const m = new Machine<HttpState, HttpEvent, HttpEffect, undefined, HttpPhase>({
    init: makeConn(),
    transitions: makeTransitions(maxBody),
    events: () => [...events],
    phase: (s) => s.phase,
    phases: ALL_PHASES,
    terminal: isTerminal,
    stateKey: makeStateKey(maxBody),
  })
    .invariant("request body never exceeds declared or maximum length", (s) =>
      boundedBody(s, maxBody)
    )
    .onExit(
      "ReadingHeaders",
      "leaving ReadingHeaders requires Host and forbids Transfer-Encoding",
      mandatoryHostAndNoTe
    )
    .never(
      "Content-Length and Transfer-Encoding never co-occur",
      (s) => s.contentLength !== null && s.transferEncoding !== null
    )
    .never(
      "keep-alive is never enabled on 400 error responses",
      (s) =>
        s.phase === "WritingResponse" && s.status === 400 && s.keepAlive
    )
    .forbidTransition("ReadingHeaders", "ReadingRequestLine")
    .forbidTransition("ReadingBody", "ReadingHeaders")
    .forbidTransition("ReadingBody", "ReadingRequestLine")
    .forbidTransition("WritingResponse", "ReadingHeaders")
    .forbidTransition("WritingResponse", "ReadingBody")
    .effectRequires(
      "responses are only emitted when entering WritingResponse",
      (fx) => fx.type === "SendResponse",
      (old, _ev, next) =>
        old.phase !== "WritingResponse" && next.phase === "WritingResponse"
    )
    .effectRequires(
      "200 OK requires Host and no Transfer-Encoding",
      (fx) => fx.type === "SendResponse" && fx.status === 200,
      (_old, _ev, next) =>
        next.host !== null && next.transferEncoding === null
    )
    .terminalImmutable()
    .canAlwaysReachTerminal();
  if (requiredPhases.length > 0) {
    m.requirePhases(requiredPhases);
  }
  return m;
}

function verifySplitLineDetection(): void {
  const splitEvents: HttpEvent[] = [
    { type: "Bytes", data: "GET / HTTP/1.1\r\n" },
    { type: "Bytes", data: "Host: " },
    { type: "Bytes", data: "a\r\n" },
    { type: "Bytes", data: "\r" },
    { type: "Bytes", data: "\n" },
    { type: "ResponseWritten" },
    { type: "Eof" },
  ];

  // Real machine passes under split-line reads.
  const okReport = makeModel(MODEL_MAX_BODY, splitEvents, [])
    .verify(10_000)
    .assertOk();
  assert.equal(okReport.ok, true, okReport.formatPretty());
  assert.equal(okReport.exhaustive, true);

  // Deliberately buggy machine that skips the Host check when `\r\n` is split across reads.
  const realTransitions = makeTransitions(MODEL_MAX_BODY);
  const realOnHeaders = realTransitions.ReadingHeaders!;

  const buggyModel = new Machine<HttpState, HttpEvent, HttpEffect, undefined, HttpPhase>({
    init: makeConn(),
    transitions: {
      ...realTransitions,
      ReadingHeaders(s, ev) {
        if (
          ev.type === "Bytes" &&
          s.buf === "\r" &&
          ev.data === "\n" &&
          s.contentLength === null &&
          s.transferEncoding === null
        ) {
          return [
            {
              ...makeConn(),
              phase: "WritingResponse",
              keepAlive: s.keepAlive,
              status: 200,
              responseBody: "ok",
            },
            [
              {
                type: "SendResponse",
                status: 200,
                body: "ok",
                close: !s.keepAlive,
              },
            ],
          ];
        }
        return realOnHeaders(s, ev);
      },
    },
    events: () => splitEvents,
    phase: (s) => s.phase,
    phases: ALL_PHASES,
    terminal: isTerminal,
    stateKey: makeStateKey(MODEL_MAX_BODY),
  }).onExit(
    "ReadingHeaders",
    "leaving ReadingHeaders requires Host and forbids Transfer-Encoding",
    mandatoryHostAndNoTe
  );

  const buggyReport = buggyModel.verify(10_000);
  assert.equal(
    buggyReport.ok,
    false,
    "buggy split-line machine must be caught by stateKey"
  );
  assert.equal(
    buggyReport.violation?.rule,
    "leaving ReadingHeaders requires Host and forbids Transfer-Encoding"
  );
}

// ---------------------------------------------------------------------------
// Node `net` TCP Driver & Server
// ---------------------------------------------------------------------------

class HttpConnDriver implements Driver<HttpState, HttpEvent, HttpEffect> {
  private readonly chunks: Array<HttpEvent> = [];
  private waiter: ((ev: HttpEvent) => void) | null = null;
  private ended = false;

  constructor(private readonly socket: net.Socket) {
    socket.on("data", (buf: Buffer) => {
      this.push({ type: "Bytes", data: buf.toString("latin1") });
    });
    const onEnd = () => {
      if (!this.ended) {
        this.ended = true;
        this.push({ type: "Eof" });
      }
    };
    socket.on("end", onEnd);
    socket.on("close", onEnd);
    socket.on("error", onEnd);
  }

  private push(ev: HttpEvent): void {
    if (this.waiter) {
      const resolve = this.waiter;
      this.waiter = null;
      resolve(ev);
    } else {
      this.chunks.push(ev);
    }
  }

  nextEvent(): Promise<HttpEvent> | HttpEvent {
    const next = this.chunks.shift();
    if (next) return next;
    if (this.ended) return { type: "Eof" };
    return new Promise<HttpEvent>((resolve) => {
      this.waiter = resolve;
    });
  }

  handle(effect: HttpEffect): Promise<HttpEvent | void> | void {
    if (effect.type === "SendResponse") {
      const reason = effect.status === 200 ? "OK" : "Bad Request";
      const bodyBuf = Buffer.from(effect.body, "latin1");
      const connHdr = effect.close ? "close" : "keep-alive";
      const head =
        `HTTP/1.1 ${effect.status} ${reason}\r\n` +
        `Content-Length: ${bodyBuf.length}\r\n` +
        `Connection: ${connHdr}\r\n\r\n`;
      const payload = Buffer.concat([Buffer.from(head, "latin1"), bodyBuf]);
      return new Promise<HttpEvent>((resolve) => {
        if (this.socket.destroyed) {
          resolve({ type: "Eof" });
          return;
        }
        this.socket.write(payload, (err) => {
          resolve(err ? { type: "Eof" } : { type: "ResponseWritten" });
        });
      });
    }

    if (effect.type === "CloseSocket") {
      if (!this.socket.destroyed) {
        this.socket.end();
      }
    }
  }
}

function startHttpServer(
  host = "127.0.0.1",
  port = 0,
  maxBody = SERVER_MAX_BODY
): Promise<net.Server> {
  const serverModel = makeModel(maxBody);
  const server = net.createServer((socket) => {
    void serverModel
      .actor(new HttpConnDriver(socket))
      .run()
      .catch(() => {
        socket.destroy();
      });
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve(server));
  });
}

// ---------------------------------------------------------------------------
// End-to-End Localhost TCP Roundtrip Test
// ---------------------------------------------------------------------------

class ResponseReader {
  private buf = "";
  private closed = false;
  private waiter: (() => void) | null = null;

  constructor(private readonly socket: net.Socket) {
    socket.on("data", (chunk: Buffer) => {
      this.buf += chunk.toString("latin1");
      this.wake();
    });
    const onClose = () => {
      this.closed = true;
      this.wake();
    };
    socket.on("end", onClose);
    socket.on("close", onClose);
    socket.on("error", onClose);
  }

  private wake(): void {
    if (this.waiter) {
      const fn = this.waiter;
      this.waiter = null;
      fn();
    }
  }

  private waitMore(): Promise<void> {
    if (this.closed) return Promise.resolve();
    return new Promise((resolve) => {
      this.waiter = resolve;
    });
  }

  async readResponse(): Promise<{
    status: string;
    headers: Record<string, string>;
    body: string;
  }> {
    while (!this.buf.includes("\r\n\r\n")) {
      if (this.closed) throw new Error("unexpected EOF reading headers");
      await this.waitMore();
    }
    const split = this.buf.indexOf("\r\n\r\n");
    const rawHead = this.buf.slice(0, split);
    this.buf = this.buf.slice(split + 4);

    const lines = rawHead.split("\r\n");
    const status = lines[0]!;
    const headers: Record<string, string> = {};
    for (const line of lines.slice(1)) {
      const idx = line.indexOf(":");
      if (idx !== -1) {
        headers[line.slice(0, idx).trim().toLowerCase()] = line
          .slice(idx + 1)
          .trim();
      }
    }
    const cl = Number(headers["content-length"] ?? "0");
    while (this.buf.length < cl) {
      if (this.closed) throw new Error("unexpected EOF reading body");
      await this.waitMore();
    }
    const body = this.buf.slice(0, cl);
    this.buf = this.buf.slice(cl);
    return { status, headers, body };
  }

  async waitForClose(): Promise<void> {
    while (!this.closed) {
      await this.waitMore();
    }
  }
}

function connect(port: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port }, () =>
      resolve(socket)
    );
    socket.once("error", reject);
  });
}

function writeChunk(socket: net.Socket, data: string): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.write(data, "latin1", (err) => (err ? reject(err) : resolve()));
  });
}

async function runTcpRoundtripTests(): Promise<void> {
  const server = await startHttpServer("127.0.0.1", 0, SERVER_MAX_BODY);
  const addr = server.address();
  assert(addr && typeof addr !== "string");
  const { port } = addr;

  try {
    // 1. Keep-alive connection: GET / followed by fragmented POST /echo with Connection: close
    const sock1 = await connect(port);
    const reader1 = new ResponseReader(sock1);
    await writeChunk(sock1, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    const res1 = await reader1.readResponse();
    assert.equal(res1.status, "HTTP/1.1 200 OK");
    assert.equal(res1.headers["connection"], "keep-alive");
    assert.equal(res1.body, "ok");

    for (const chunk of [
      "POST /echo HTTP/1.1\r\n",
      "Host: localhost\r\n",
      "Connection: close\r\n",
      "Content-Length: 5\r\n\r",
      "\nhe",
      "llo",
    ]) {
      await writeChunk(sock1, chunk);
    }
    const res2 = await reader1.readResponse();
    assert.equal(res2.status, "HTTP/1.1 200 OK");
    assert.equal(res2.headers["connection"], "close");
    assert.equal(res2.body, "hello");
    await reader1.waitForClose();
    sock1.destroy();

    // 2. Bad request (400): conflicting Content-Length + Transfer-Encoding
    const sock2 = await connect(port);
    const reader2 = new ResponseReader(sock2);
    await writeChunk(
      sock2,
      "POST / HTTP/1.1\r\n" +
        "Host: localhost\r\n" +
        "Content-Length: 2\r\n" +
        "Transfer-Encoding: chunked\r\n\r\n"
    );
    const res3 = await reader2.readResponse();
    assert.equal(res3.status, "HTTP/1.1 400 Bad Request");
    assert.equal(res3.headers["connection"], "close");
    assert.equal(res3.body, "bad request");
    await reader2.waitForClose();
    sock2.destroy();
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes("--serve")) {
    const hostIdx = args.indexOf("--host");
    const portIdx = args.indexOf("--port");
    const host = hostIdx !== -1 && args[hostIdx + 1] ? args[hostIdx + 1]! : "127.0.0.1";
    const port =
      portIdx !== -1 && args[portIdx + 1]
        ? Number(args[portIdx + 1])
        : Number(process.env["PORT"] ?? "8080");
    const server = await startHttpServer(host, port, SERVER_MAX_BODY);
    const addr = server.address();
    assert(addr && typeof addr !== "string");
    console.log(`HTTP/1.1 server listening on http://${addr.address}:${addr.port}`);
    return;
  }

  const report = makeModel(MODEL_MAX_BODY).verify(10_000).assertOk();
  assert.equal(report.exhaustive, true);
  assert.equal(report.phasesReached, ALL_PHASES.length);
  console.log(`PASS [HTTP Server]: ${report.formatCompact()}`);

  verifySplitLineDetection();
  console.log(
    "PASS [Split-Line Bug Detection]: buggy missing-Host handler caught under stateKey"
  );

  await runTcpRoundtripTests();
  console.log(
    "PASS [TCP Roundtrip]: GET + keep-alive + fragmented POST + 400 CL/TE rejection"
  );
}

await main();
