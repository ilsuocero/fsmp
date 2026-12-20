use std::net::SocketAddr;

use fsmp_bridge::smtp::handle_smtp_session;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let bind: SocketAddr = std::env::var("FSMP_SMTP_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:1025".to_string())
        .parse()?;
    let listener = TcpListener::bind(bind).await?;
    tracing::info!(%bind, "starting fsmp-bridge fail-closed local SMTP");
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            let _ = handle_smtp_session(stream).await;
        });
    }
}
