//! The scan's masking set (§ 5.4 item 12, § 7.8): every secret gitleaks found (read from the
//! replica's source copy at the reported span, never stored) and every private registry token
//! of the project. Applied to evidence excerpts, candidate and finding text, Reporter output,
//! isolated-test code and anything derived from step output before it is stored.
//!
//! Only the spans are persisted (`analyser_runs.stats.secret_spans` of gitleaks: file and
//! line/column numbers, no secret), so any replica can rebuild the set from its own copy.

use analysers::{REDACTION, SecretSpan, extract_secret, mask_text, secret_needles};
use app_core::domain::{AnalyserTool, PhaseStatus, ScanPhase};
use app_core::repo::scans::{self, ScanRow};
use app_core::repo::{analysers as hits_repo, registries};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use super::ScanEnv;

/// A gitleaks span as stored in `analyser_runs.stats.secret_spans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSpan {
    pub file: String,
    pub span: SecretSpan,
}

/// The needles of one scan.
#[derive(Debug, Clone, Default)]
pub struct Masker {
    needles: Vec<String>,
}

impl Masker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a secret (and its re-wrapped lines, § 29.1 item 14).
    pub fn add(&mut self, secret: &str) {
        for n in secret_needles(secret) {
            if !self.needles.contains(&n) {
                self.needles.push(n);
            }
        }
        // Longest first, so a needle that contains another is replaced whole.
        self.needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
    }

    /// Adds a registry token with the forms the broker masks too (§ 29.1 item 19).
    pub fn add_token(&mut self, token: &str) {
        if token.is_empty() {
            return;
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        self.add(token);
        self.add(&b64.encode(token));
        self.add(&b64.encode(format!("token:{token}")));
    }

    /// The needles (for the agents' own masking of prompts and results).
    pub fn needles(&self) -> &[String] {
        &self.needles
    }

    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    /// `text` with every secret replaced by the redaction marker.
    pub fn mask(&self, text: &str) -> String {
        if self.needles.is_empty() {
            return text.to_owned();
        }
        mask_text(text, &self.needles)
    }

    /// As [`Masker::mask`] for an optional value.
    pub fn mask_opt(&self, text: Option<&str>) -> Option<String> {
        text.map(|t| self.mask(t))
    }

    /// Masks every string inside a JSON value.
    pub fn mask_json(&self, v: &serde_json::Value) -> serde_json::Value {
        use serde_json::Value;
        match v {
            Value::String(s) => Value::String(self.mask(s)),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.mask_json(x)).collect()),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, x)| (k.clone(), self.mask_json(x)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    /// The marker the analysers crate uses.
    pub fn redaction() -> &'static str {
        REDACTION
    }

    /// Builds the set of a scan; the flag says whether it is final (the analysers phase ended,
    /// so no further spans can appear).
    pub async fn load(env: &ScanEnv, scan: &ScanRow) -> anyhow::Result<(Self, bool)> {
        let mut m = Self::new();
        let runs = hits_repo::runs(&env.pool, scan.id).await?;
        let spans: Vec<StoredSpan> = runs
            .iter()
            .filter(|r| r.tool == AnalyserTool::Gitleaks)
            .filter_map(|r| r.stats.get("secret_spans").cloned())
            .filter_map(|v| serde_json::from_value::<Vec<StoredSpan>>(v).ok())
            .flatten()
            .collect();
        if !spans.is_empty() {
            let root = super::source::root(env, scan).await?;
            for s in &spans {
                if let Some(content) = super::source::read_text(&root, &s.file)
                    && let Some(secret) = extract_secret(&content, &s.span)
                {
                    m.add(&secret);
                }
            }
        }
        if let Some(keyring) = env.keyring.as_deref() {
            let mut conn = env.pool.acquire().await?;
            for r in registries::for_scan(&mut conn, keyring, scan.project_id).await? {
                if let Some(t) = r.token {
                    m.add_token(&t.0);
                }
            }
        }
        let mut conn = env.pool.acquire().await?;
        let final_ = scans::phase(&mut conn, scan.id, ScanPhase::Analysers)
            .await?
            .is_some_and(|p| {
                matches!(
                    p.status,
                    PhaseStatus::Done | PhaseStatus::Failed | PhaseStatus::Skipped
                )
            });
        Ok((m, final_))
    }
}

#[cfg(test)]
mod tests {
    /// A fake AWS-style key id, assembled so the source holds no key-shaped literal.
    const FAKE_KEY: &str = concat!("AKIA", "ABCDEFGHIJKLMNOP");
    use super::*;

    #[test]
    fn masks_secrets_tokens_and_their_encodings() {
        let mut m = Masker::new();
        m.add(FAKE_KEY);
        m.add_token("npm_TOKENVALUE123");
        let b64 = base64::engine::general_purpose::STANDARD.encode("token:npm_TOKENVALUE123");
        let text = format!("key={FAKE_KEY} auth={b64} raw npm_TOKENVALUE123");
        let out = m.mask(&text);
        assert!(!out.contains(FAKE_KEY));
        assert!(!out.contains("npm_TOKENVALUE123"));
        assert!(!out.contains(&b64));
        assert!(out.contains(REDACTION));
        let j = m.mask_json(&serde_json::json!({"a": [format!("x {FAKE_KEY}")]}));
        assert!(!j.to_string().contains("AKIA"));
    }
}
