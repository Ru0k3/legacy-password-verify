//! Legacy iterated constructions, from their public specifications:
//! md5crypt / apr1 (Poul-Henning Kamp), sha256crypt / sha512crypt
//! (Ulrich Drepper's SHA-crypt spec), phpass (Openwall portable hashes).
//! The digest primitives themselves come from RustCrypto crates.

use crate::encoding::crypt_b64_push;
use md5::{Digest, Md5};
use sha2::{Sha256, Sha512};

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// md5crypt checksum body (22 crypt-base64 chars). `magic` is `$1$` for
/// md5crypt / Cisco type 5, `$apr1$` for Apache apr1. Salt is truncated
/// to 8 bytes, as every implementation of the format does.
pub(crate) fn md5_crypt_checksum(password: &[u8], magic: &str, salt: &[u8]) -> String {
    let salt = &salt[..salt.len().min(8)];
    let alt = md5(&[password, salt, password]);

    let mut ctx = Md5::new();
    ctx.update(password);
    ctx.update(magic.as_bytes());
    ctx.update(salt);
    let mut remaining = password.len();
    while remaining > 0 {
        let take = remaining.min(16);
        ctx.update(&alt[..take]);
        remaining -= take;
    }
    let mut i = password.len();
    while i > 0 {
        if i & 1 == 1 {
            ctx.update([0u8]);
        } else {
            ctx.update(&password[..1]);
        }
        i >>= 1;
    }
    let mut digest: [u8; 16] = ctx.finalize().into();

    for round in 0..1000u32 {
        let mut ctx = Md5::new();
        ctx.update(if round % 2 == 1 { password } else { &digest });
        if round % 3 != 0 {
            ctx.update(salt);
        }
        if round % 7 != 0 {
            ctx.update(password);
        }
        ctx.update(if round % 2 == 1 { &digest } else { password });
        digest = ctx.finalize().into();
    }

    let mut out = String::with_capacity(22);
    for (a, b, c) in [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)] {
        let v = (u32::from(digest[a]) << 16) | (u32::from(digest[b]) << 8) | u32::from(digest[c]);
        crypt_b64_push(&mut out, v, 4);
    }
    crypt_b64_push(&mut out, u32::from(digest[11]), 2);
    out
}

/// phpass checksum body (22 chars). `count_log2` is the iteration exponent
/// stored in the hash; the caller enforces the cost cap.
pub(crate) fn phpass_checksum(password: &[u8], count_log2: u32, salt: &[u8]) -> String {
    let mut digest = md5(&[salt, password]);
    for _ in 0..(1u64 << count_log2) {
        digest = md5(&[&digest, password]);
    }
    // phpass encode64: little-endian 3-byte groups, then the last byte.
    let mut out = String::with_capacity(22);
    let mut i = 0;
    while i < 16 {
        let mut v = u32::from(digest[i]);
        if i + 1 < 16 {
            v |= u32::from(digest[i + 1]) << 8;
        }
        if i + 2 < 16 {
            v |= u32::from(digest[i + 2]) << 16;
        }
        let chars = if i + 2 < 16 { 4 } else { 2 };
        crypt_b64_push(&mut out, v, chars);
        i += 3;
    }
    out
}

trait ShaCrypt {
    const OUT: usize;
    fn hash(parts: &[&[u8]]) -> Vec<u8>;
    fn encode(digest: &[u8]) -> String;
}

impl ShaCrypt for Sha256 {
    const OUT: usize = 32;
    fn hash(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().to_vec()
    }
    fn encode(d: &[u8]) -> String {
        let mut out = String::with_capacity(43);
        for (a, b, c) in [
            (0, 10, 20),
            (21, 1, 11),
            (12, 22, 2),
            (3, 13, 23),
            (24, 4, 14),
            (15, 25, 5),
            (6, 16, 26),
            (27, 7, 17),
            (18, 28, 8),
            (9, 19, 29),
        ] {
            let v = (u32::from(d[a]) << 16) | (u32::from(d[b]) << 8) | u32::from(d[c]);
            crypt_b64_push(&mut out, v, 4);
        }
        crypt_b64_push(&mut out, (u32::from(d[31]) << 8) | u32::from(d[30]), 3);
        out
    }
}

impl ShaCrypt for Sha512 {
    const OUT: usize = 64;
    fn hash(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = Sha512::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().to_vec()
    }
    fn encode(d: &[u8]) -> String {
        let mut out = String::with_capacity(86);
        for (a, b, c) in [
            (0, 21, 42),
            (22, 43, 1),
            (44, 2, 23),
            (3, 24, 45),
            (25, 46, 4),
            (47, 5, 26),
            (6, 27, 48),
            (28, 49, 7),
            (50, 8, 29),
            (9, 30, 51),
            (31, 52, 10),
            (53, 11, 32),
            (12, 33, 54),
            (34, 55, 13),
            (56, 14, 35),
            (15, 36, 57),
            (37, 58, 16),
            (59, 17, 38),
            (18, 39, 60),
            (40, 61, 19),
            (62, 20, 41),
        ] {
            let v = (u32::from(d[a]) << 16) | (u32::from(d[b]) << 8) | u32::from(d[c]);
            crypt_b64_push(&mut out, v, 4);
        }
        crypt_b64_push(&mut out, u32::from(d[63]), 2);
        out
    }
}

fn repeat_to(digest: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let take = (len - out.len()).min(digest.len());
        out.extend_from_slice(&digest[..take]);
    }
    out
}

fn sha_crypt<D: ShaCrypt>(password: &[u8], salt: &[u8], rounds: u32) -> String {
    let salt = &salt[..salt.len().min(16)];
    let b = D::hash(&[password, salt, password]);

    // Digest A.
    let mut a_parts: Vec<&[u8]> = vec![password, salt];
    let mut remaining = password.len();
    while remaining > 0 {
        let take = remaining.min(D::OUT);
        a_parts.push(&b[..take]);
        remaining -= take;
    }
    let mut bits = password.len();
    while bits > 0 {
        a_parts.push(if bits & 1 == 1 { &b } else { password });
        bits >>= 1;
    }
    let mut c = D::hash(&a_parts);

    // P sequence: hash of the password repeated len(password) times.
    let dp = D::hash(&vec![password; password.len()]);
    let p = repeat_to(&dp, password.len());

    // S sequence: hash of the salt repeated 16 + A[0] times.
    let ds = D::hash(&vec![salt; 16 + usize::from(c[0])]);
    let s = repeat_to(&ds, salt.len());

    for round in 0..rounds {
        let mut parts: Vec<&[u8]> = Vec::with_capacity(4);
        parts.push(if round % 2 == 1 { &p } else { &c });
        if round % 3 != 0 {
            parts.push(&s);
        }
        if round % 7 != 0 {
            parts.push(&p);
        }
        parts.push(if round % 2 == 1 { &c } else { &p });
        c = D::hash(&parts);
    }
    D::encode(&c)
}

pub(crate) fn sha256_crypt_checksum(password: &[u8], salt: &[u8], rounds: u32) -> String {
    sha_crypt::<Sha256>(password, salt, rounds)
}

pub(crate) fn sha512_crypt_checksum(password: &[u8], salt: &[u8], rounds: u32) -> String {
    sha_crypt::<Sha512>(password, salt, rounds)
}
