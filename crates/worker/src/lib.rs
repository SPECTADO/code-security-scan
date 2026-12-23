//! Background worker library: the job handlers and the per-job runner used by the `worker`
//! binary (kept in a library so the lease handling can be tested), and the stage 2 scan
//! orchestration ([`scan`], WP5).

pub mod handlers;
pub mod llm_health;
pub mod llm_limits; // § 34.5
pub mod llm_setup;
pub mod maintenance;
pub mod profile;
pub mod project_cleanup; // § 35.2
pub mod repo_access; // § 35.1
pub mod repo_visibility;
pub mod runner;
pub mod scan;
pub mod scheduler;
