//! Findings engine (WP7; `docs/design/stage2.md` § 11-16): pure, exhaustively tested logic used
//! by the worker (WP5) and the API (WP8). The repositories that store its results are
//! `crate::repo::{findings, threat_models, verdict_cache}`.
//!
//! - [`severity`]: rule v1 over the Critic's facts and the effective severity (§ 12.2, § 12.3);
//! - [`cvss`]: the CVSS 4.0 base vector and score (§ 12.4);
//! - [`cwe`]: CWE equivalence classes (§ 14.1);
//! - [`fingerprint`]: finding identity resolved from the index, move matching, the code context
//!   fingerprint over the frozen unit set and control fingerprints (§ 11.4, § 14.1, § 14.2);
//! - [`lifecycle`]: the transition table of § 15;
//! - [`overrides`]: when an approved severity override ends (§ 12.5);
//! - [`verdict`]: Critic verdicts -> outcomes, levels and lifecycle effects, control rechecks,
//!   isolated-test results (§ 11.3, § 11.4, § 13, § 14.4);
//! - [`canonical`]: canonical JSON and hashing shared by the fingerprints and content hashes.

pub mod canonical;
pub mod cvss;
pub mod cwe;
pub mod fingerprint;
pub mod lifecycle;
pub mod overrides;
pub mod severity;
pub mod verdict;

use crate::{AppError, NotImplemented};

/// Errors of the findings engine.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FindingsError {
    #[error(transparent)]
    NotImplemented(#[from] NotImplemented),
    /// Input the rule cannot work with (an unknown CWE, a malformed vector).
    #[error("invalid input: {0}")]
    Invalid(String),
    /// A lifecycle transition that is not allowed for this actor (§ 15).
    #[error("transition refused: {0}")]
    Refused(&'static str),
}

impl From<FindingsError> for AppError {
    fn from(e: FindingsError) -> Self {
        match e {
            FindingsError::NotImplemented(n) => n.into(),
            FindingsError::Invalid(m) => AppError::Internal(format!("findings engine: {m}")),
            FindingsError::Refused(why) => AppError::conflict(why),
        }
    }
}

pub type FindingsResult<T> = Result<T, FindingsError>;
