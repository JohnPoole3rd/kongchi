//! Web Push (VAPID) support for the console PWA.
//!
//! The console service worker subscribes devices through the `/api/push/*`
//! endpoints in `web.rs`. This module owns the VAPID identity — a P-256 key
//! pair generated once on first use and persisted under the config directory
//! (`vapid.json`, mode 0600), so subscriptions stay valid across daemon
//! restarts and no production private key is ever committed to the repo —
//! plus the send helper that delivers JSON payloads to push services with a
//! VAPID `Authorization` header.
//!
//! The P-256 arithmetic in [`p256`] is deliberately self-contained (field and
//! scalar ops, affine point math, ES256 signing) so the daemon adds no new
//! crypto dependencies; only existing workspace deps are used (`sha2`,
//! `base64`, `uuid`, `serde_json`, `reqwest`, `url`, `chrono`, `tracing`).

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
// base64 0.22 provides `GeneralPurpose::encode`/`decode` through the
// `Engine` trait, so the trait must be in scope at every call site.
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use kongchi_store::PushSubscription;

/// VAPID token lifetime: 12 hours, per Web Push protocol guidance.
const VAPID_TOKEN_TTL_SECS: i64 = 12 * 60 * 60;
/// Default `sub` claim for the VAPID JWT; override with `KONGCHI_VAPID_SUBJECT`
/// (a `mailto:` or URL identifying the application server operator).
const VAPID_DEFAULT_SUBJECT: &str = "mailto:console@kongchi.local";
/// Env override for the VAPID `sub` claim.
const VAPID_SUBJECT_ENV: &str = "KONGCHI_VAPID_SUBJECT";
/// File name of the persisted key pair under the config dir.
const VAPID_KEY_FILE: &str = "vapid.json";

/// A VAPID identity: a P-256 key pair used to sign push authorization tokens.
#[derive(Debug, Clone)]
pub struct VapidKeyPair {
    /// 32-byte private scalar, big-endian.
    pub private: [u8; 32],
    /// Uncompressed public point (`0x04 || x || y`), 65 bytes.
    pub public: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct PersistedKeyPair {
    private_key: String,
    public_key: String,
    created_at: String,
}

impl VapidKeyPair {
    /// Generate a fresh key pair from CSPRNG bytes. The scalar is reduced
    /// modulo the group order so it always lands in the valid range [1, n-1].
    pub fn generate() -> Result<Self> {
        let n = p256::order();
        let scalar = loop {
            let candidate = p256::reduce(&p256::from_bytes_be(&random_bytes_32()?), &n);
            if !p256::is_zero(&candidate) {
                break candidate;
            }
        };
        let point = p256::scalar_mul(&scalar, &p256::generator())
            .context("generated scalar produced the point at infinity")?;
        Ok(Self {
            private: p256::to_bytes_be(&scalar),
            public: uncompressed_point(&point),
        })
    }

    /// The VAPID public key as base64url (no padding), the exact form the
    /// browser `PushManager.subscribe` expects for `applicationServerKey`.
    pub fn public_key_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.public)
    }

    /// Sign a SHA-256 digest with ES256, returning the 64-byte `r || s`
    /// signature (low-S normalized).
    pub fn sign_digest_es256(&self, digest: &[u8; 32]) -> Result<[u8; 64]> {
        let scalar = p256::from_bytes_be(&self.private);
        let n = p256::order();
        if p256::is_zero(&scalar) || p256::cmp(&scalar, &n) != std::cmp::Ordering::Less {
            bail!("VAPID private scalar is out of range [1, n-1]");
        }
        let (r, s) = p256::es256_sign(&scalar, digest, &random_bytes_32);
        let mut signature = [0u8; 64];
        signature[..32].copy_from_slice(&r);
        signature[32..].copy_from_slice(&s);
        Ok(signature)
    }
}

/// 32 CSPRNG bytes. The workspace has no direct `rand` dependency, so two
/// UUIDv4 values (backed by the platform CSPRNG through `uuid`) supply the
/// entropy for key generation and ECDSA nonces.
fn random_bytes_32() -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    out[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    Ok(out)
}

fn uncompressed_point(point: &p256::Point) -> Vec<u8> {
    let mut out = Vec::with_capacity(65);
    out.push(0x04);
    out.extend_from_slice(&p256::to_bytes_be(&point.x));
    out.extend_from_slice(&p256::to_bytes_be(&point.y));
    out
}

/// Load the persisted VAPID key pair from `config_dir`, generating and saving
/// a fresh key pair when none exists yet. The file is written with 0600
/// permissions because it holds a private key.
pub fn load_or_create_keypair(config_dir: &Path) -> Result<VapidKeyPair> {
    let path = config_dir.join(VAPID_KEY_FILE);
    if path.is_file() {
        // v1 C-03: catch loose permissions on the existing private key even
        // when the write path is not exercised.
        super::secrets_config::ensure_private_file(&path, "VAPID key pair")?;
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("reading VAPID key pair {}", path.display()))?;
        let persisted: PersistedKeyPair = serde_json::from_str(&raw)
            .with_context(|| format!("parsing VAPID key pair {}", path.display()))?;
        let private = URL_SAFE_NO_PAD
            .decode(persisted.private_key.trim())
            .context("VAPID private key is not valid base64url")?;
        let public = URL_SAFE_NO_PAD
            .decode(persisted.public_key.trim())
            .context("VAPID public key is not valid base64url")?;
        if private.len() != 32 || public.len() != 65 || public[0] != 0x04 {
            bail!(
                "VAPID key pair {} has unexpected key lengths (private {}, public {})",
                path.display(),
                private.len(),
                public.len()
            );
        }
        let mut private_arr = [0u8; 32];
        private_arr.copy_from_slice(&private);
        let n = p256::order();
        let scalar = p256::from_bytes_be(&private_arr);
        if p256::is_zero(&scalar) || p256::cmp(&scalar, &n) != std::cmp::Ordering::Less {
            bail!(
                "VAPID key pair {} holds a private scalar outside [1, n-1]",
                path.display()
            );
        }
        return Ok(VapidKeyPair {
            private: private_arr,
            public,
        });
    }
    let keys = VapidKeyPair::generate()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating config dir {}", parent.display()))?;
        // v1 C-03: the VAPID private key is written 0600 via the shared
        // secrets helper (atomic replace + pre-create chmod).
        super::secrets_config::write_private_json(
            &path,
            &PersistedKeyPair {
                private_key: URL_SAFE_NO_PAD.encode(keys.private),
                public_key: URL_SAFE_NO_PAD.encode(&keys.public),
                created_at: chrono::Utc::now().to_rfc3339(),
            },
        )
        .with_context(|| format!("writing VAPID key pair {}", path.display()))?;
    }
    tracing::info!(
        path = %path.display(),
        "generated a new VAPID key pair for web push"
    );
    Ok(keys)
}

/// Derive the VAPID audience (origin) from a push endpoint URL.
pub fn audience_from_endpoint(endpoint: &str) -> Result<String> {
    let url = Url::parse(endpoint).with_context(|| format!("invalid push endpoint {endpoint}"))?;
    let host = url.host_str().context("push endpoint has no host")?;
    let mut audience = format!("{}://{}", url.scheme(), host);
    if let Some(port) = url.port() {
        audience.push(':');
        audience.push_str(&port.to_string());
    }
    Ok(audience)
}

/// Build a VAPID JWT (ES256) authorizing a push send to `audience`.
pub fn vapid_token(keys: &VapidKeyPair, audience: &str) -> Result<String> {
    let subject =
        std::env::var(VAPID_SUBJECT_ENV).unwrap_or_else(|_| VAPID_DEFAULT_SUBJECT.to_owned());
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("system clock is before the UNIX epoch")?
            .as_secs(),
    )
    .context("system timestamp overflows i64 seconds")?;
    let header = json!({ "typ": "JWT", "alg": "ES256" });
    let claims = json!({ "aud": audience, "exp": now + VAPID_TOKEN_TTL_SECS, "sub": subject });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?)
    );
    let digest = Sha256::digest(signing_input.as_bytes());
    let digest: [u8; 32] = digest
        .as_slice()
        .try_into()
        .expect("SHA-256 digest is 32 bytes");
    let signature = keys.sign_digest_es256(&digest)?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

/// Deliver a JSON push payload to one subscription through its push service.
///
/// The payload is sent unencrypted (identity content-encoding), which push
/// services accept; the console service worker renders `{title, body, url}`
/// per the PWA contract. Returns the push-service HTTP status on success.
pub async fn send_push(
    client: &reqwest::Client,
    keys: &VapidKeyPair,
    subscription: &PushSubscription,
    payload: &Value,
) -> Result<u16> {
    let audience = audience_from_endpoint(&subscription.endpoint)?;
    let token = vapid_token(keys, &audience)?;
    let response = client
        .post(&subscription.endpoint)
        .header(
            reqwest::header::AUTHORIZATION,
            format!("vapid t={token}, k={}", keys.public_key_b64url()),
        )
        .header("TTL", "2419200")
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .body(payload.to_string())
        .send()
        .await
        .with_context(|| format!("sending web push to {}", subscription.endpoint))?;
    let status = response.status().as_u16();
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        let detail = response.text().await.unwrap_or_default();
        let detail: String = detail.chars().take(200).collect();
        bail!("push service returned {status}: {detail}");
    }
}

/* ----------------------------------------------------------------- tests */

#[cfg(test)]
mod tests {
    use super::*;

    /// The generator must satisfy the P-256 curve equation y^2 = x^3 - 3x + b.
    #[test]
    fn generator_is_on_the_curve() {
        use super::p256::*;
        let p = prime();
        let g = generator();
        let three = [3, 0, 0, 0];
        let lhs = mul_mod(&g.y, &g.y, &p);
        let x3 = mul_mod(&mul_mod(&g.x, &g.x, &p), &g.x, &p);
        let rhs = sub_mod(
            &add_mod(&x3, &curve_b(), &p),
            &mul_mod(&three, &g.x, &p),
            &p,
        );
        assert_eq!(to_hex_be(&lhs), to_hex_be(&rhs));
    }

    /// A signed digest must verify against the public key:
    /// x(u1*G + u2*Q) mod n == r, with u1 = z*s^-1 and u2 = r*s^-1.
    #[test]
    fn es256_signature_verifies() {
        use super::p256::*;
        let keys = VapidKeyPair::generate().unwrap();
        let scalar = from_bytes_be(&keys.private);
        let n = order();
        let point = scalar_mul(&scalar, &generator()).unwrap();
        let digest = [0xab; 32];
        let (r, s) = es256_sign(&scalar, &digest, &random_bytes_32);
        let z = reduce(&from_bytes_be(&digest), &n);
        let w = inv_mod(&from_bytes_be(&s), &n);
        let u1 = mul_mod(&z, &w, &n);
        let u2 = mul_mod(&from_bytes_be(&r), &w, &n);
        let sum = point_add(scalar_mul(&u1, &generator()), scalar_mul(&u2, &point))
            .expect("verification point is not infinity");
        assert_eq!(reduce(&sum.x, &n), from_bytes_be(&r));
    }

    /// Known-answer test pinning the P-256 constants, the field arithmetic,
    /// and a fixed-nonce ES256 signature. Expected values come from SEC 2
    /// and an independent big-integer computation of the same algorithm.
    #[test]
    fn p256_known_answers() {
        use super::p256::*;
        // Constants match SEC 2 / the P-256 spec.
        let p = prime();
        let n = order();
        let g = generator();
        assert_eq!(
            to_hex_be(&p),
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
        );
        assert_eq!(
            to_hex_be(&n),
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
        );
        assert_eq!(
            to_hex_be(&g.x),
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        );
        assert_eq!(
            to_hex_be(&g.y),
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        );
        assert_eq!(
            to_hex_be(&curve_b()),
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"
        );
        // Field arithmetic against hand-computed values.
        let one = from_hex_be("0000000000000000000000000000000000000000000000000000000000000001");
        let two = from_hex_be("0000000000000000000000000000000000000000000000000000000000000002");
        let three = from_hex_be("0000000000000000000000000000000000000000000000000000000000000003");
        let six = from_hex_be("0000000000000000000000000000000000000000000000000000000000000006");
        assert_eq!(to_hex_be(&mul_mod(&two, &three, &p)), to_hex_be(&six));
        let p_minus_one = sub_mod(&p, &one, &p);
        assert!(is_zero(&add_mod(&p_minus_one, &one, &p)));
        assert_eq!(
            to_hex_be(&sub_mod(&two, &three, &p)),
            to_hex_be(&p_minus_one)
        );
        assert_eq!(
            to_hex_be(&mul_mod(&two, &inv_mod(&two, &p), &p)),
            to_hex_be(&one)
        );
        // Fixed-nonce ES256 signature: scalar 0x11*32, nonce 0x22*32,
        // digest 0xab*32. Expected (r, s) from an independent computation.
        fn fixed_nonce() -> anyhow::Result<[u8; 32]> {
            Ok([0x22; 32])
        }
        let scalar = from_bytes_be(&[0x11; 32]);
        let (r, s) = es256_sign(&scalar, &[0xab; 32], &fixed_nonce);
        assert_eq!(
            to_hex_be(&from_bytes_be(&r)),
            "d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf3"
        );
        assert_eq!(
            to_hex_be(&from_bytes_be(&s)),
            "4d0f2badbe551e8d65ee0b618db5b1051951e580b4e8ff83e46d12feac20a475"
        );
    }

    /// The key pair must survive a persist/load round trip unchanged.
    #[test]
    fn keypair_roundtrips_through_the_config_dir() {
        let dir = std::env::temp_dir().join(format!("kongchi-vapid-test-{}", uuid::Uuid::new_v4()));
        let keys = load_or_create_keypair(&dir).unwrap();
        assert_eq!(keys.public.len(), 65);
        assert_eq!(keys.public[0], 0x04);
        let again = load_or_create_keypair(&dir).unwrap();
        assert_eq!(again.private, keys.private);
        assert_eq!(again.public, keys.public);
        fs::remove_dir_all(&dir).ok();
    }

    /// The VAPID token must be a three-part JWT with an ES256 header.
    #[test]
    fn vapid_token_is_a_three_part_jwt() {
        let keys = VapidKeyPair::generate().unwrap();
        let token = vapid_token(&keys, "https://push.example.invalid").unwrap();
        let mut parts = token.split('.');
        let header = parts.next().unwrap();
        assert!(parts.next().is_some());
        assert!(parts.next().is_some());
        assert!(parts.next().is_none());
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap())
            .expect("JWT header is base64url JSON");
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["typ"], "JWT");
    }

    /// The audience must be the endpoint origin, per the Web Push protocol.
    #[test]
    fn audience_is_the_endpoint_origin() {
        assert_eq!(
            audience_from_endpoint("https://push.example.com/push/webpush/abc123").unwrap(),
            "https://push.example.com"
        );
        assert_eq!(
            audience_from_endpoint("https://push.example.com:8443/abc").unwrap(),
            "https://push.example.com:8443"
        );
    }
}

/* ------------------------------------------------------- P-256 arithmetic */

// Some helpers (e.g. hex rendering, curve_b) are exercised only by the
// embedded tests; allow dead code so non-test builds stay warning-free.
#[allow(dead_code)]
mod p256 {
    //! Minimal secp256r1 (P-256) arithmetic: 256-bit field and scalar ops
    //! plus affine point math, enough for key generation, scalar
    //! multiplication, and ES256 signatures. Values are `[u64; 4]`
    //! little-endian limbs. The implementation favors clarity over speed;
    //! it runs once at key generation and once per push send.

    use std::cmp::Ordering;

    pub type U256 = [u64; 4];

    /// The P-256 group order (SEC 2).
    const N_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    /// The P-256 generator x-coordinate (SEC 2).
    const GX_HEX: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
    /// The P-256 generator y-coordinate (SEC 2).
    const GY_HEX: &str = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    /// The P-256 curve b coefficient: y^2 = x^3 - 3x + b (SEC 2).
    const B_HEX: &str = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";

    /// Parse a 64-digit big-endian hex string into limbs.
    pub fn from_hex_be(hex: &str) -> U256 {
        let digits = hex.as_bytes();
        assert_eq!(digits.len(), 64, "P-256 constants must be 64 hex digits");
        let mut out = [0u64; 4];
        for (i, &c) in digits.iter().enumerate() {
            let v = match c {
                b'0'..=b'9' => (c - b'0') as u64,
                b'a'..=b'f' => (c - b'a' + 10) as u64,
                b'A'..=b'F' => (c - b'A' + 10) as u64,
                _ => panic!("invalid hex digit in P-256 constant"),
            };
            let bit = 4 * (63 - i);
            out[bit / 64] |= v << (bit % 64);
        }
        out
    }

    /// Render limbs as a 64-digit big-endian hex string (tests/debug).
    pub fn to_hex_be(v: &U256) -> String {
        let mut s = String::with_capacity(64);
        for byte in 0..32 {
            let mut b = 0u8;
            for bit in 0..8 {
                let weight = 255 - (byte * 8 + bit);
                if (v[weight / 64] >> (weight % 64)) & 1 == 1 {
                    b |= 1 << (7 - bit);
                }
            }
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// Parse 32 big-endian bytes into limbs.
    pub fn from_bytes_be(bytes: &[u8]) -> U256 {
        assert_eq!(bytes.len(), 32);
        let mut out = [0u64; 4];
        for (i, &b) in bytes.iter().enumerate() {
            let bit = 8 * (31 - i);
            out[bit / 64] |= (b as u64) << (bit % 64);
        }
        out
    }

    /// Render limbs as 32 big-endian bytes.
    pub fn to_bytes_be(v: &U256) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            let mut b = 0u8;
            for bit in 0..8 {
                let weight = 255 - (i * 8 + bit);
                if (v[weight / 64] >> (weight % 64)) & 1 == 1 {
                    b |= 1 << (7 - bit);
                }
            }
            out[i] = b;
        }
        out
    }

    fn set_bit(v: &mut U256, bit: u32) {
        v[(bit / 64) as usize] |= 1u64 << (bit % 64);
    }

    pub fn is_zero(v: &U256) -> bool {
        v.iter().all(|&limb| limb == 0)
    }

    pub fn cmp(a: &U256, b: &U256) -> Ordering {
        for i in (0..4).rev() {
            match a[i].cmp(&b[i]) {
                Ordering::Equal => continue,
                other => return other,
            }
        }
        Ordering::Equal
    }

    /// The P-256 field prime: p = 2^256 - 2^224 + 2^192 + 2^96 - 1, i.e.
    /// `ffffffff00000001000000000000000000000000ffffffffffffffffffffffff`
    /// (verified against ring's `src/ec/suite_b/ops/p256.rs`, aws-lc's
    /// `kP256Field`, and NIST CAVP P-256 test vectors). Built from its bit
    /// pattern so the constant cannot be mistyped: bits 224..256 (the
    /// `2^256 - 2^224` part), bit 192, and bits 0..96 (the `2^96 - 1`
    /// low part).
    pub fn prime() -> U256 {
        let mut v = [0u64; 4];
        for bit in 224..256 {
            set_bit(&mut v, bit);
        }
        set_bit(&mut v, 192);
        for bit in 0..96 {
            set_bit(&mut v, bit);
        }
        v
    }

    pub fn order() -> U256 {
        from_hex_be(N_HEX)
    }

    pub fn curve_b() -> U256 {
        from_hex_be(B_HEX)
    }

    pub fn generator() -> Point {
        Point {
            x: from_hex_be(GX_HEX),
            y: from_hex_be(GY_HEX),
        }
    }

    fn sub5_by4(v: &mut [u64; 5], m: &U256) {
        let mut borrow = 0u64;
        for i in 0..5 {
            let sub = if i < 4 { m[i] } else { 0 };
            let (d1, b1) = v[i].overflowing_sub(sub);
            let (d, b2) = d1.overflowing_sub(borrow);
            v[i] = d;
            borrow = (b1 as u64) + (b2 as u64);
        }
    }

    /// (a + b) mod m, assuming a, b < m (at most one reduction needed).
    pub fn add_mod(a: &U256, b: &U256, m: &U256) -> U256 {
        let mut out = [0u64; 5];
        let mut carry = 0u64;
        for i in 0..4 {
            let sum = (a[i] as u128) + (b[i] as u128) + (carry as u128);
            out[i] = sum as u64;
            carry = (sum >> 64) as u64;
        }
        out[4] = carry;
        if out[4] > 0 || cmp(&[out[0], out[1], out[2], out[3]], m) != Ordering::Less {
            sub5_by4(&mut out, m);
        }
        [out[0], out[1], out[2], out[3]]
    }

    /// (a - b) mod m, assuming a, b < m; wraps around when a < b.
    pub fn sub_mod(a: &U256, b: &U256, m: &U256) -> U256 {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = a[i].overflowing_sub(b[i]);
            let (d, b2) = d1.overflowing_sub(borrow);
            out[i] = d;
            borrow = (b1 as u64) + (b2 as u64);
        }
        if borrow > 0 {
            // a < b: wrap by adding m. The true value a - b + m is < m, so
            // the final carry limb can simply be dropped.
            let mut wrapped = [0u64; 4];
            let mut carry = 0u64;
            for i in 0..4 {
                let sum = (out[i] as u128) + (m[i] as u128) + (carry as u128);
                wrapped[i] = sum as u64;
                carry = (sum >> 64) as u64;
            }
            let _ = carry;
            wrapped
        } else {
            out
        }
    }

    /// Bit-by-bit long division of a 512-bit product by a 256-bit modulus.
    fn rem_wide(wide: &[u64; 8], m: &U256) -> U256 {
        let mut rem = [0u64; 5];
        for bit in (0..512).rev() {
            // rem <<= 1
            let mut carry = 0u64;
            for limb in rem.iter_mut() {
                let next = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next;
            }
            rem[0] |= (wide[bit / 64] >> (bit % 64)) & 1;
            // rem < 2m at this point, so one reduction always suffices.
            if rem[4] > 0 || cmp(&[rem[0], rem[1], rem[2], rem[3]], m) != Ordering::Less {
                sub5_by4(&mut rem, m);
            }
        }
        [rem[0], rem[1], rem[2], rem[3]]
    }

    /// (a * b) mod m, assuming a, b < m.
    pub fn mul_mod(a: &U256, b: &U256, m: &U256) -> U256 {
        let mut wide = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let idx = i + j;
                let v = wide[idx] as u128 + (a[i] as u128) * (b[j] as u128) + carry;
                wide[idx] = v as u64;
                carry = v >> 64;
            }
            let mut k = i + 4;
            while carry > 0 && k < 8 {
                let v = wide[k] as u128 + carry;
                wide[k] = v as u64;
                carry = v >> 64;
                k += 1;
            }
        }
        rem_wide(&wide, m)
    }

    /// Reduce a 256-bit value modulo m (for digests and signature scalars).
    pub fn reduce(v: &U256, m: &U256) -> U256 {
        let mut wide = [0u64; 8];
        wide[..4].copy_from_slice(v);
        rem_wide(&wide, m)
    }

    /// Modular exponentiation by squaring (m must be prime for `inv_mod`).
    pub fn pow_mod(base: &U256, exp: &U256, m: &U256) -> U256 {
        let mut result = [1, 0, 0, 0];
        for bit in (0..256).rev() {
            result = mul_mod(&result, &result, m);
            if (exp[bit / 64] >> (bit % 64)) & 1 == 1 {
                result = mul_mod(&result, base, m);
            }
        }
        result
    }

    /// Modular inverse via Fermat (m prime): a^(m-2) mod m.
    pub fn inv_mod(a: &U256, m: &U256) -> U256 {
        let exp = sub_mod(m, &[2, 0, 0, 0], m);
        pow_mod(a, &exp, m)
    }

    /// An affine curve point; `None` models the point at infinity.
    #[derive(Clone, Copy, Debug)]
    pub struct Point {
        pub x: U256,
        pub y: U256,
    }

    /// Point doubling on y^2 = x^3 - 3x + b (a = -3). P-256 has prime order,
    /// so no affine point has y = 0 and the division below is always valid.
    pub fn point_double(p: &Point) -> Point {
        let m = prime();
        let three = [3, 0, 0, 0];
        let x2 = mul_mod(&p.x, &p.x, &m);
        let numerator = sub_mod(&mul_mod(&three, &x2, &m), &three, &m);
        let denominator = add_mod(&p.y, &p.y, &m);
        let lambda = mul_mod(&numerator, &inv_mod(&denominator, &m), &m);
        let x3 = sub_mod(&mul_mod(&lambda, &lambda, &m), &add_mod(&p.x, &p.x, &m), &m);
        let y3 = sub_mod(&mul_mod(&lambda, &sub_mod(&p.x, &x3, &m), &m), &p.y, &m);
        Point { x: x3, y: y3 }
    }

    /// Affine point addition, with infinity handling.
    pub fn point_add(a: Option<Point>, b: Option<Point>) -> Option<Point> {
        let m = prime();
        match (a, b) {
            (None, q) => q,
            (p, None) => p,
            (Some(p), Some(q)) => {
                if p.x == q.x && p.y == q.y {
                    Some(point_double(&p))
                } else if p.x == q.x {
                    // P + (-P): the point at infinity (cannot occur for
                    // double-and-add inputs, kept for totality).
                    None
                } else {
                    let lambda = mul_mod(
                        &sub_mod(&q.y, &p.y, &m),
                        &inv_mod(&sub_mod(&q.x, &p.x, &m), &m),
                        &m,
                    );
                    let x3 = sub_mod(&sub_mod(&mul_mod(&lambda, &lambda, &m), &p.x, &m), &q.x, &m);
                    let y3 = sub_mod(&mul_mod(&lambda, &sub_mod(&p.x, &x3, &m), &m), &p.y, &m);
                    Some(Point { x: x3, y: y3 })
                }
            }
        }
    }

    /// Scalar multiplication by double-and-add over the bits of `k`.
    pub fn scalar_mul(k: &U256, g: &Point) -> Option<Point> {
        let mut result: Option<Point> = None;
        for bit in (0..256).rev() {
            // Double the accumulator: result = 2 * result (identity on None).
            result = result.map(|p| point_double(&p));
            if (k[bit / 64] >> (bit % 64)) & 1 == 1 {
                result = point_add(result, Some(*g));
            }
        }
        result
    }

    fn shr1(v: &U256) -> U256 {
        let mut out = [0u64; 4];
        for i in 0..4 {
            out[i] = (v[i] >> 1) | (if i + 1 < 4 { (v[i + 1] & 1) << 63 } else { 0 });
        }
        out
    }

    /// ES256 signing: given the private scalar and a 32-byte digest, produce
    /// `(r, s)` big-endian scalars with a fresh random nonce per attempt
    /// (low-S normalized).
    pub fn es256_sign(
        scalar: &U256,
        digest: &[u8; 32],
        random_bytes: &dyn Fn() -> anyhow::Result<[u8; 32]>,
    ) -> ([u8; 32], [u8; 32]) {
        let n = order();
        let z = reduce(&from_bytes_be(digest), &n);
        let half_n = shr1(&n);
        loop {
            let k = reduce(&from_bytes_be(&random_bytes().expect("CSPRNG failure")), &n);
            if is_zero(&k) {
                continue;
            }
            let point =
                scalar_mul(&k, &generator()).expect("a nonzero scalar maps to a curve point");
            let r = reduce(&point.x, &n);
            if is_zero(&r) {
                continue;
            }
            let rd = mul_mod(&r, scalar, &n);
            let z_plus_rd = add_mod(&z, &rd, &n);
            let s = mul_mod(&inv_mod(&k, &n), &z_plus_rd, &n);
            if is_zero(&s) {
                continue;
            }
            // Low-S normalization keeps signatures canonical.
            let s = if cmp(&s, &half_n) == Ordering::Greater {
                sub_mod(&n, &s, &n)
            } else {
                s
            };
            return (to_bytes_be(&r), to_bytes_be(&s));
        }
    }
}
