mod handlers;

use axum::{routing::get, Router};
use handlers::users::{create_user, get_user};

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/users/:id", get(get_user))
        .route("/users", axum::routing::post(create_user));
    serve(app).await;
}

async fn serve(app: Router) {
    let _ = app;
}
