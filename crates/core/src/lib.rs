//! Core safety engine for AI-Cleaner.
//!
//! Safety Constitution S9: `unsafe_code` is denied crate-wide; only `sys`
//! permits FFI with explicit `// SAFETY:` blocks naming the invariant. All
//! remaining modules enforce `#![forbid(unsafe_code)]`.

#![deny(unsafe_code)]

pub mod cache;
pub mod config;
pub mod db;
pub mod dedupe;
pub mod delete_project;
pub mod duplicates;
pub mod env_setup;
pub mod error;
pub mod exclusions;
pub mod fs_identity;
pub mod git;
pub mod hasher;
pub mod lock;
pub mod long_path;
pub mod metrics;
pub mod ports;
pub mod prune;
pub mod repos;
pub mod scanner;
pub mod share;
pub mod store;
pub mod sys;
pub mod untracked;

pub use store::journal;
pub use store::planner;
