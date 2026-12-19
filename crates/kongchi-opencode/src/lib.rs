//! Minimal, typed access to the OpenCode HTTP API.
//!
//! The V2 API is experimental. Kongchi keeps all OpenCode coupling in this
//! crate so schema drift is caught in one place.

pub mod client;
pub mod discovery;
pub mod types;

pub use client::{session_path_segment, ClientError, OpencodeClient};
pub use discovery::{discover, DiscoveryError, Endpoint};
pub use types::{ConfigEntry, ServerInfo};
