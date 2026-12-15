//! Minimal anyhow stub for the offline verification harness.
#[derive(Debug)]
pub struct Error(pub String);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for Error {}
pub type Result<T, E = Error> = std::result::Result<T, E>;
pub trait Context<T, E> {
    fn with_context<C, F>(self, f: F) -> Result<T>
    where
        F: FnOnce() -> C,
        C: std::fmt::Display;
    fn context<C>(self, ctx: C) -> Result<T>
    where
        C: std::fmt::Display;
}
impl<T, E: std::fmt::Display> Context<T, E> for std::result::Result<T, E> {
    fn with_context<C, F>(self, f: F) -> Result<T>
    where
        F: FnOnce() -> C,
        C: std::fmt::Display,
    {
        self.map_err(|error| Error(format!("{}: {error}", f())))
    }
    fn context<C>(self, ctx: C) -> Result<T>
    where
        C: std::fmt::Display,
    {
        self.map_err(|error| Error(format!("{ctx}: {error}")))
    }
}
#[macro_export]
macro_rules! anyhow {
    ($($arg:tt)*) => { $crate::Error(format!($($arg)*)) };
}
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => { return Err($crate::anyhow!($($arg)*)) };
}