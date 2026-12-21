//! Background worker library: the job handlers and the per-job runner used by the `worker`
//! binary (kept in a library so the lease handling can be tested), and the stage 2 scan
//! orchestration ([`scan`], WP5).

pub mod handlers;
pub mod llm_health; // § 34.5
pub mod llm_setup;
pub mod maintenance;
pub mod profile;
pub mod repo_visibility;
pub mod runner;
pub mod scan;
pub mod scheduler;
