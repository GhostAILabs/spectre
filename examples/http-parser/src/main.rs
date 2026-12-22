use http_parser::{HttpCtx, HttpEffect, HttpStreamParser, verify_parser_bfs, verify_parser_hybrid};

fn parse_and_print(label: &str, raw: &[u8], chunk_size: usize) {
    let ctx = HttpCtx {
        max_headers: 16,
        max_body_bytes: 1024,
    };
    let mut stream = HttpStreamParser::new(ctx);
    for chunk in raw.chunks(chunk_size) {
        stream.feed(chunk);
    }
    stream.finish();

    println!("=== {label} ===");
    println!(
        "phase: {:?}, bytes_consumed: {}",
        stream.state().phase,
        stream.state().bytes_consumed
    );
    if let Some(err) = stream.state().error {
        println!("rejected: {err}");
    }
    for effect in stream.effects() {
        let HttpEffect::RequestReady(req) = effect;
        println!(
            "ready: {} {} {} ({} headers, body={:?})",
            req.method,
            req.target,
            req.version,
            req.headers.len(),
            String::from_utf8_lossy(&req.body)
        );
    }
    println!();
}

fn main() {
    let get_req = b"GET /hello HTTP/1.1\r\nHost: example.com\r\nAccept: text/plain\r\n\r\n";
    parse_and_print("Valid GET (7-byte chunks)", get_req, 7);

    let post_req = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nworld";
    parse_and_print("Valid POST with body (3-byte chunks)", post_req, 3);

    let smuggling_req = b"POST /admin HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nworld";
    parse_and_print("CL+TE smuggling attempt", smuggling_req, 16);

    println!("=== Exhaustive BFS Verification ===");
    match verify_parser_bfs() {
        Ok(report) => {
            println!(
                "PASS: {} states, {} transitions, {} phases, exhaustive={}",
                report.states_explored,
                report.transitions_checked,
                report.phases_covered,
                report.exhaustive
            );
        }
        Err(violation) => {
            eprintln!("FAIL: {violation}");
            std::process::exit(1);
        }
    }

    println!("=== Hybrid Verification (BFS + Seeded Fuzz) ===");
    match verify_parser_hybrid(0x5EED_0001) {
        Ok(report) => {
            println!(
                "PASS: {} states, {} transitions, {} phases, exhaustive={}",
                report.states_explored,
                report.transitions_checked,
                report.phases_covered,
                report.exhaustive
            );
        }
        Err(violation) => {
            eprintln!("FAIL: {violation}");
            std::process::exit(1);
        }
    }
}
