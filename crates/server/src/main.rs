use salvo::prelude::*;
use server::{AppConfig, AppState, Db, metrics_service, service};
use tokio::signal;
use tracing::info;

fn main() -> anyhow::Result<()> {
    if std::env::args_os().skip(1).eq(["--version"]) {
        println!("flagon-server {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let env = server::config::Settings::load()?;
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            env.get("RUST_LOG").unwrap_or_default(),
        ))
        .init();
    let config = AppConfig::from_settings(&env)?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(config))
}

async fn run(config: AppConfig) -> anyhow::Result<()> {
    let db = Db::connect_with(&config.database_url, &config.db_pool)?;
    // Disposable development harnesses provision an empty database.
    if config.development_mode {
        db.run_migrations(&config.database_url).await?;
    } else {
        db.check_runtime_role().await?;
    }
    let state = AppState::new(config.clone(), db)?;

    let metrics_acceptor = TcpListener::new(config.metrics_bind.to_string())
        .bind()
        .await;
    let metrics_server = Server::new(metrics_acceptor);
    let metrics_handle = metrics_server.handle();
    let admin_server = Server::new(TcpListener::new(config.admin_bind.to_string()).bind().await);
    let admin_handle = admin_server.handle();
    info!(bind = %config.admin_bind, "flagon audit listener starting");
    info!(bind = %config.metrics_bind, "flagon metrics listener starting");

    let acceptor = TcpListener::new(config.bind.to_string()).bind().await;
    info!(
        bind = %config.bind,
        public_base_url = %config.public_base_url,
        service_id = %config.service_id,
        development_mode = config.development_mode,
        "flagon starting"
    );

    let server = Server::new(acceptor);
    let handle = server.handle();
    tokio::spawn(async move {
        shutdown_signal().await;
        let grace = Some(std::time::Duration::from_secs(15));
        handle.stop_graceful(grace);
        admin_handle.stop_graceful(grace);
        metrics_handle.stop_graceful(grace);
    });
    tokio::join!(
        server.serve(service(state.clone())),
        admin_server.serve(server::admin_service(state.clone())),
        metrics_server.serve(metrics_service(state)),
    );
    info!("flagon stopped");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = signal::ctrl_c().await {
            tracing::error!(%e, "failed to install Ctrl-C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(e) => tracing::error!(%e, "failed to install SIGTERM handler"),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received SIGINT"),
        _ = terminate => info!("received SIGTERM"),
    }
}
