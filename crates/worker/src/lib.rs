//! Background worker library: the job handlers and the per-job runner used by the `worker`
//! binary (kept in a library so the lease handling can be tested).

pub mod handlers;
pub mod runner;
