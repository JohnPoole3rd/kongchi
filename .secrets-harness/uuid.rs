//! Minimal uuid stub for the offline verification harness.
use std::sync::atomic::{AtomicU64, Ordering};
pub struct Uuid([u8; 16]);
pub struct Simple(Uuid);
impl std::fmt::Display for Simple {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
impl Uuid {
    pub fn new_v4() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&nanos.to_be_bytes());
        bytes[8..16].copy_from_slice(&count.to_be_bytes());
        Uuid(bytes)
    }
    pub fn simple(self) -> Simple {
        Simple(self)
    }
}