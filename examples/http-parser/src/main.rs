use http_parser::{
    HttpCtx, HttpEffect, HttpParser, HttpStreamParser, verify_parser_bfs, verify_parser_hybrid,
};
use spectre_verify::{VerifyReport, Violation};

fn parse_and_print(label: &str, raw: &[u8], chunk: usize) {
    let mut stream = HttpStreamParser::new(HttpCtx {
        max_headers: 16,
        max_body_bytes: 1024,
    });
    raw.chunks(chunk).for_each(|c| stream.feed(c));
    stream.finish();
    let s = stream.state();
    println!(
        "=== {label} ===\nphase: {:?}, bytes_consumed: {}",
        s.phase(),
        s.bytes_consumed
    );
    if let Some(err) = s.error() {
        println!("rejected: {err}");
    }
    for HttpEffect::RequestReady(r) in stream.effects() {
        let b = String::from_utf8_lossy(&r.body);
        println!(
            "ready: {} {} {} ({} hdrs, body={b:?})",
            r.method,
            r.target,
            r.version,
            r.headers.len()
        );
    }
    println!();
}

fn show(label: &str, res: Result<VerifyReport, Violation<HttpParser>>) {
    let r = res.unwrap_or_else(|v| {
        eprintln!("FAIL: {v}");
        std::process::exit(1);
    });
    println!(
        "=== {label} ===\nPASS: {} states, {} transitions, {} phases, exhaustive={}",
        r.states_explored, r.transitions_checked, r.phases_covered, r.exhaustive
    );
}

fn main() {
    let cases: [(&str, &[u8], usize); 3] = [
        ("Valid GET (7-byte chunks)", b"GET /hello HTTP/1.1\r\nHost: example.com\r\nAccept: text/plain\r\n\r\n", 7),
        ("Valid POST with body (3-byte chunks)", b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nworld", 3),
        ("CL+TE smuggling attempt", b"POST /admin HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nworld", 16),
    ];
    cases
        .into_iter()
        .for_each(|(l, r, c)| parse_and_print(l, r, c));
    show("Exhaustive BFS Verification", verify_parser_bfs());
    show(
        "Hybrid Verification (BFS + Fuzz)",
        verify_parser_hybrid(0x5EED_0001),
    );
}
