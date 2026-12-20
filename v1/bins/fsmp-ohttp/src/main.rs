use std::net::SocketAddr;

use fsmp_crypto::OhttpKeypair;
use fsmp_ohttp::{build_router, OhttpState};
use fsmp_transport::{build_http_client, SsrfPolicy};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let bind: SocketAddr = std::env::var("FSMP_BIND_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8104".to_string())
        .parse()?;
    let allow_local = std::env::var("FSMP_OHTTP_ALLOW_LOCAL").as_deref() == Ok("1");
    let ssrf_policy = if allow_local {
        SsrfPolicy::for_local_tests()
    } else {
        SsrfPolicy::default()
    };
    let state = OhttpState {
        kp: OhttpKeypair::generate(1)?,
        ssrf_policy,
        client: build_http_client(15)?,
    };
    tracing::info!(%bind, "starting fsmp-ohttp relay");
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
