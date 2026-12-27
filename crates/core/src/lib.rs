//! Core safety engine for AI-Cleaner.
//!
//! Safety Constitution S9: `unsafe_code` is denied crate-wide; only `sys`
//! permits FFI with explicit `// SAFETY:` blocks naming the invariant. All
//! remaining modules enforce `#![forbid(unsafe_code)]`.

#![deny(unsafe_code)]

pub mod config;
pub mod db;
pub mod error;
pub mod fs_identity;
pub mod hasher;
pub mod journal;
pub mod lock;
pub mod long_path;
pub mod planner;
pub mod scanner;
pub mod store;
pub mod sys;
