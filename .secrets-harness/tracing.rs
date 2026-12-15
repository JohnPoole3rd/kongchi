//! Minimal tracing stub for the offline verification harness.
//!
//! Uses recursive token-tree munching so field lists (`key = %value`,
//! `key = ?value`) can be followed by a message literal, which a plain
//! `$value:expr` repetition cannot.
#[macro_export]
macro_rules! info {
    ($($tt:tt)*) => {
        $crate::tracing_impl!($($tt)*);
    };
}
#[macro_export]
macro_rules! warn {
    ($($tt:tt)*) => {
        $crate::tracing_impl!($($tt)*);
    };
}
#[macro_export]
macro_rules! error {
    ($($tt:tt)*) => {
        $crate::tracing_impl!($($tt)*);
    };
}
#[macro_export]
macro_rules! tracing_impl {
    ($msg:literal) => {{
        let _ = $msg;
    }};
    ($key:ident = % $value:expr, $($rest:tt)*) => {{
        let _ = ($value, stringify!($key));
        $crate::tracing_impl!($($rest)*);
    }};
    ($key:ident = ? $value:expr, $($rest:tt)*) => {{
        let _ = ($value, stringify!($key));
        $crate::tracing_impl!($($rest)*);
    }};
}