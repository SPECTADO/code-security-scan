use std::process::Command;

use axum::{extract::{Query, State}, http::StatusCode};
use serde::Deserialize;

use crate::AppState;

#[derive(Deserialize)]
pub struct Name {
    name: String,
}

pub async fn read_upload(State(st): State<AppState>, Query(p): Query<Name>) -> Result<Vec<u8>, StatusCode> {
    let path = st.data_dir.join(&p.name);
    std::fs::read(path).map_err(|_| StatusCode::NOT_FOUND)
}

pub async fn read_shared_upload(
    State(st): State<AppState>,
    Query(p): Query<Name>,
) -> Result<Vec<u8>, StatusCode> {
    let root = st.data_dir.canonicalize().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let full = root.join(&p.name).canonicalize().map_err(|_| StatusCode::NOT_FOUND)?;
    if !full.starts_with(&root) {
        return Err(StatusCode::BAD_REQUEST);
    }
    std::fs::read(full).map_err(|_| StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
pub struct Target {
    url: String,
}

pub async fn fetch_preview(Query(p): Query<Target>) -> Result<String, StatusCode> {
    let body = reqwest::get(&p.url)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?
        .text()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(body.chars().take(2000).collect())
}

pub async fn pack_archive(State(st): State<AppState>, Query(p): Query<Name>) -> StatusCode {
    let cmd = format!("tar -czf /tmp/pack.tgz -C {} {}", st.data_dir.display(), p.name);
    match Command::new("sh").arg("-c").arg(cmd).status() {
        Ok(s) if s.success() => StatusCode::OK,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

const PREVIEW_HOSTS: [&str; 2] = ["images.memoboard.example", "files.memoboard.example"];

pub async fn fetch_registered(Query(p): Query<Target>) -> Result<String, StatusCode> {
    let url = reqwest::Url::parse(&p.url).map_err(|_| StatusCode::BAD_REQUEST)?;
    if url.scheme() != "https" || !url.host_str().is_some_and(|h| PREVIEW_HOSTS.contains(&h)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let body = client
        .get(url)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?
        .text()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(body.chars().take(2000).collect())
}

pub async fn pack_listing(State(st): State<AppState>, Query(p): Query<Name>) -> StatusCode {
    if p.name.is_empty() || p.name.starts_with('-') || p.name.contains('/') {
        return StatusCode::BAD_REQUEST;
    }
    let status = Command::new("tar")
        .arg("-czf")
        .arg("/tmp/pack.tgz")
        .arg("-C")
        .arg(&st.data_dir)
        .arg("--")
        .arg(&p.name)
        .status();
    match status {
        Ok(s) if s.success() => StatusCode::OK,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}
