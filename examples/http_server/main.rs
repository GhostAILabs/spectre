//! Runnable Tokio HTTP/1.1 echo server backed by a verified Sans-I/O parser.

mod parser;
mod server;

use std::io;
use tokio::net::TcpListener;

use crate::parser::{HttpCtx, verify_parser_bfs, verify_parser_hybrid};

#[tokio::main]
async fn main() -> io::Result<()> {
    let bfs = verify_parser_bfs().expect("BFS verification failed");
    let hyb = verify_parser_hybrid(0x5EED_0001).expect("hybrid verification failed");
    println!(
        "verified HttpParser: BFS {} states ({} transitions, exhaustive={}) | Hybrid {} transitions",
        bfs.states_explored, bfs.transitions_checked, bfs.exhaustive, hyb.transitions_checked
    );

    let addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = TcpListener::bind(&addr).await?;
    println!("listening on http://{addr}");

    let ctx = HttpCtx {
        max_headers: 32,
        max_body_bytes: 64 * 1024,
    };
    server::serve(listener, ctx, server::echo_handler).await
}
