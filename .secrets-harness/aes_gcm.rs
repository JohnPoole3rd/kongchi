//! Minimal aes-gcm stub for the offline verification harness.
pub mod aead {
    pub mod rand_core {
        pub trait RngCore {
            fn fill_bytes(&mut self, dest: &mut [u8]);
        }
    }
    pub struct OsRng;
    impl rand_core::RngCore for OsRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            use std::sync::atomic::{AtomicU64, Ordering};
            use std::time::{SystemTime, UNIX_EPOCH};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default();
            let mut state = (nanos as u64)
                ^ COUNTER
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_mul(6364136223846793005);
            if state == 0 {
                state = 0x9E3779B97F4A7C15;
            }
            for byte in dest.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = (state & 0xff) as u8;
            }
        }
    }
}