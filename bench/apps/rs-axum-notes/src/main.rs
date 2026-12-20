mod boards;
mod files;
mod tokens;

use axum::{routing::get, routing::post, Router};
use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub data_dir: std::path::PathBuf,
}

#[tokio::main]
async fn main() {
    let pool = PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
        .await
        .unwrap();
    let state = AppState {
        pool,
        data_dir: std::env::var("DATA_DIR").unwrap_or_else(|_| "./data".into()).into(),
    };
    let app = Router::new()
        .route("/boards/search", get(boards::search))
        .route("/boards/titles", get(boards::titles))
        .route("/files", get(files::read_upload))
        .route("/files/shared", get(files::read_shared_upload))
        .route("/previews", post(files::fetch_preview))
        .route("/previews/packed", post(files::pack_archive))
        .route("/previews/registered", post(files::fetch_registered))
        .route("/previews/listing", post(files::pack_listing))
        .route("/tokens/login", post(tokens::login))
        .route("/tokens/verify", post(tokens::verify))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
