//! Core configuration and path types for Kongchi.

pub mod config;
pub mod error;
pub mod paths;

pub use config::{
    BrokerConfig, KongchiConfig, NixConfig, NotifyConfig, RepoConfig, RepoDevshellMode,
};
pub use error::{Error, Result};
pub use paths::Paths;
