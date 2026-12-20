use axum::{extract::{Query, State}, Json};
use serde::Deserialize;
use sqlx::Row;

use crate::AppState;

#[derive(Deserialize)]
pub struct Search {
    q: String,
    owner: i64,
}

pub async fn search(State(st): State<AppState>, Query(p): Query<Search>) -> Json<Vec<String>> {
    let sql = format!(
        "SELECT title FROM boards WHERE owner_id = {} AND title LIKE '%{}%'",
        p.owner, p.q
    );
    let rows = sqlx::query(&sql).fetch_all(&st.pool).await.unwrap_or_default();
    Json(rows.iter().map(|r| r.get::<String, _>("title")).collect())
}

pub async fn titles(State(st): State<AppState>, Query(p): Query<Search>) -> Json<Vec<String>> {
    let pattern = format!("%{}%", p.q);
    let rows = sqlx::query("SELECT title FROM boards WHERE owner_id = $1 AND title LIKE $2")
        .bind(p.owner)
        .bind(pattern)
        .fetch_all(&st.pool)
        .await
        .unwrap_or_default();
    Json(rows.iter().map(|r| r.get::<String, _>("title")).collect())
}
