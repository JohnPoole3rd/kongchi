//! Durable state store for Kongchi.

pub mod error;
pub mod model;
pub mod store;

pub use error::{Result, StoreError};
pub use model::{NewRun, Run, Task};
pub use store::Store;
