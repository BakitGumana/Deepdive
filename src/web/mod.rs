#[cfg(feature = "web")]
pub mod jobs;
#[cfg(feature = "web")]
pub mod routes;
#[cfg(feature = "web")]
pub mod state;

#[cfg(feature = "web")]
// no axum imports needed here
#[cfg(feature = "web")]
use std::net::SocketAddr;
#[cfg(feature = "web")]
use tower_http::cors::CorsLayer;

#[cfg(feature = "web")]
pub async fn serve(host: &str, port: u16, token: Option<String>) -> anyhow::Result<()> {
    let state = state::AppState::new(token);
    let app = routes::router(state).layer(CorsLayer::permissive());

    let addr: SocketAddr = format!("{}:{}", host, port).parse()?;
    println!("deepdive web console: http://{}", addr);
    println!("press Ctrl+C to stop");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
