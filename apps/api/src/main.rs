use martyrdom_api::{AppState, Config, router};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("martyrdom_api=info,tower_http=info")),
        )
        .with_target(false)
        .compact()
        .init();

    let config = Config::from_env()?;
    let bind = config.bind;
    if !bind.ip().is_loopback() {
        return Err("MARTYRDOM_BIND must be a loopback address in local mode".into());
    }
    let state = AppState::bootstrap(config)?;
    if let Err(error) = state.resume_interrupted_analyses() {
        tracing::warn!(error = %error, "could not auto-resume interrupted analyses");
    }
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(address = %listener.local_addr()?, analytics = state.analytics.engine_name(), "Martyrdom API listening");
    axum::serve(listener, router(state)).await?;
    Ok(())
}
