//! Pure-Rust RFC 4226 / RFC 6238 TOTP (SHA-1, 6 digits, 30s period, ±1 step skew).
//! Used strictly for server-verified admin 2FA on `org_only` directories.

use data_encoding::BASE32_NOPAD;
use zeroize::Zeroizing;

use crate::{ct_eq, random_bytes, CryptoError};

const TOTP_STEP_S: u64 = 30;
const TOTP_DIGITS: u32 = 6;
const TOTP_MOD: u32 = 1_000_000;

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xefcdab89;
    let mut h2: u32 = 0x98badcfe;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xc3d2e1f0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1(key);
        k_block[..20].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    for &b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha1(&inner);

    let mut outer = Vec::with_capacity(64 + 20);
    for &b in &k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

fn hotp_6(key: &[u8], counter: u64) -> String {
    let mac = hmac_sha1(key, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let bin_code = (((mac[offset] & 0x7f) as u32) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    format!("{:06}", bin_code % TOTP_MOD)
}

fn decode_secret_b32(secret_b32: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let normalized: String = secret_b32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    if normalized.len() < 16 {
        return Err(CryptoError::Encoding("TOTP secret too short".to_string()));
    }
    BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Encoding("invalid base32 TOTP secret".to_string()))
}

/// Generates a random 160-bit Base32 TOTP secret (compatible with all RFC 6238 apps).
pub fn generate_totp_secret_b32() -> Zeroizing<String> {
    let raw = Zeroizing::new(random_bytes::<20>());
    Zeroizing::new(BASE32_NOPAD.encode(raw.as_slice()))
}

/// Computes the 6-digit RFC 6238 TOTP code for `unix_s`.
pub fn totp_code_at(secret_b32: &str, unix_s: u64) -> Result<String, CryptoError> {
    let key = decode_secret_b32(secret_b32)?;
    Ok(hotp_6(&key, unix_s / TOTP_STEP_S))
}

/// Verifies a 6-digit TOTP code against `unix_s` with ±1 step clock skew tolerance.
/// Returns the matched 30s time step so callers can enforce single-use replay protection.
pub fn verify_totp_step(secret_b32: &str, code: &str, unix_s: u64) -> Result<u64, CryptoError> {
    let clean = code.trim();
    if clean.len() != TOTP_DIGITS as usize || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CryptoError::InvalidSignature);
    }
    let key = decode_secret_b32(secret_b32)?;
    let cur_step = unix_s / TOTP_STEP_S;
    let candidates = [cur_step.saturating_sub(1), cur_step, cur_step + 1];
    let mut matched: Option<u64> = None;
    for step in candidates {
        let expected = hotp_6(&key, step);
        if ct_eq(expected.as_bytes(), clean.as_bytes()) && matched.is_none() {
            matched = Some(step);
        }
    }
    matched.ok_or(CryptoError::InvalidSignature)
}

fn pct_encode_uri(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Builds a standard `otpauth://totp/...` URI for QR code scanning.
pub fn build_totp_otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    let label = format!("{}:{}", pct_encode_uri(issuer), pct_encode_uri(account));
    format!(
        "otpauth://totp/{label}?secret={}&issuer={}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_S}",
        secret_b32.trim().to_ascii_uppercase(),
        pct_encode_uri(issuer),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4226_and_rfc6238_vectors() {
        let key = b"12345678901234567890";
        let expected = ["755224", "287082", "359152", "969429", "338314"];
        for (c, exp) in expected.iter().enumerate() {
            assert_eq!(&hotp_6(key, c as u64), exp);
        }
        let sec = BASE32_NOPAD.encode(key);
        // RFC 6238 SHA-1 vector at t=59s is 94287082 -> last 6 digits 287082.
        assert_eq!(totp_code_at(&sec, 59).unwrap(), "287082");
        assert_eq!(verify_totp_step(&sec, "287082", 59).unwrap(), 1);
        // ±1 step skew accepted
        assert_eq!(verify_totp_step(&sec, "287082", 89).unwrap(), 1);
        assert!(verify_totp_step(&sec, "000000", 59).is_err());
        assert!(verify_totp_step(&sec, "28708", 59).is_err());

        let gen = generate_totp_secret_b32();
        let code = totp_code_at(&gen, 1_700_000_000).unwrap();
        assert!(verify_totp_step(&gen, &code, 1_700_000_000).is_ok());
        let uri = build_totp_otpauth_uri("FSMP Admin", "acme.com", &gen);
        assert!(uri.starts_with("otpauth://totp/FSMP%20Admin:acme.com?secret="));
    }
}
