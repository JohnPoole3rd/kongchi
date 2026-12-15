//! Minimal base64 stub for the offline verification harness.
#[derive(Debug)]
pub struct DecodeError;
impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid base64")
    }
}
pub trait Engine {
    fn encode<T: AsRef<[u8]>>(&self, input: T) -> String;
    fn decode<T: AsRef<[u8]>>(&self, input: T) -> Result<Vec<u8>, DecodeError>;
}
pub mod engine {
    pub mod general_purpose {
        #[derive(Clone, Copy)]
        pub struct GeneralPurpose {
            pub pad: bool,
            pub url_safe: bool,
        }
        pub const STANDARD: GeneralPurpose = GeneralPurpose {
            pad: true,
            url_safe: false,
        };
        pub const URL_SAFE_NO_PAD: GeneralPurpose = GeneralPurpose {
            pad: false,
            url_safe: true,
        };
        use super::super::{DecodeError, Engine};
        const STD_ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const URL_ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        impl Engine for GeneralPurpose {
            fn encode<T: AsRef<[u8]>>(&self, input: T) -> String {
                let alphabet = if self.url_safe { URL_ALPHABET } else { STD_ALPHABET };
                let input = input.as_ref();
                let mut out = String::new();
                for chunk in input.chunks(3) {
                    let mut bits = [0u8; 3];
                    bits[..chunk.len()].copy_from_slice(chunk);
                    let n = (bits[0] as u32) << 16 | (bits[1] as u32) << 8 | bits[2] as u32;
                    out.push(alphabet[(n >> 18) as usize & 63] as char);
                    out.push(alphabet[(n >> 12) as usize & 63] as char);
                    if chunk.len() > 1 {
                        out.push(alphabet[(n >> 6) as usize & 63] as char);
                    }
                    if chunk.len() > 2 {
                        out.push(alphabet[n as usize & 63] as char);
                    }
                }
                if self.pad && input.len() % 3 != 0 {
                    let missing = 3 - input.len() % 3;
                    out.push_str(&"=".repeat(missing));
                }
                out
            }
            fn decode<T: AsRef<[u8]>>(&self, input: T) -> Result<Vec<u8>, DecodeError> {
                let value = |byte: u8| -> Option<u8> {
                    match byte {
                        b'A'..=b'Z' => Some(byte - b'A'),
                        b'a'..=b'z' => Some(byte - b'a' + 26),
                        b'0'..=b'9' => Some(byte - b'0' + 52),
                        b'+' | b'-' => Some(62),
                        b'/' | b'_' => Some(63),
                        _ => None,
                    }
                };
                let mut bits: u32 = 0;
                let mut bit_count = 0u32;
                let mut out = Vec::new();
                for byte in input.as_ref() {
                    if *byte == b'=' {
                        break;
                    }
                    let value = value(*byte).ok_or(DecodeError)?;
                    bits = (bits << 6) | value as u32;
                    bit_count += 6;
                    if bit_count >= 8 {
                        bit_count -= 8;
                        out.push((bits >> bit_count) as u8);
                    }
                }
                Ok(out)
            }
        }
    }
}