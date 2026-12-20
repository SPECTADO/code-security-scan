use axum::Json;
use md5::{Digest, Md5};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

const SIGNING_KEY: &str = "memoboard-signing-key-7f3a91";

#[derive(Deserialize)]
pub struct Login {
    user: String,
}

pub async fn login(Json(p): Json<Login>) -> String {
    let mut h = Md5::new();
    h.update(SIGNING_KEY.as_bytes());
    h.update(p.user.as_bytes());
    format!("{}.{:x}", p.user, h.finalize())
}

#[derive(Deserialize)]
pub struct Verify {
    token: String,
}

pub async fn verify(Json(p): Json<Verify>) -> bool {
    let Some((user, tag)) = p.token.split_once('.') else {
        return false;
    };
    let key = std::env::var("TOKEN_KEY").unwrap_or_default();
    let mut h = Sha256::new();
    h.update(key.as_bytes());
    h.update(user.as_bytes());
    let expected = format!("{:x}", h.finalize());
    expected.as_bytes().ct_eq(tag.as_bytes()).into()
}
