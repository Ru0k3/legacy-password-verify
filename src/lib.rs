//! Verify legacy password hashes, identify their scheme, and flag them
//! for rehashing on next successful login.
//!
//! This is a migration reader, not a password hashing library: it never
//! creates new legacy hashes. Verify with [`verify`], and when
//! [`needs_update`] is true, store a fresh Argon2id/bcrypt hash of the
//! password you just checked — [`verify_and_update`] wires that flow.
//!
//! It covers a *subset* of the schemes the Python passlib library
//! supports (see the README for the exact list and the gaps) and is not
//! affiliated with, endorsed by, or derived from the Python passlib
//! project; the name is descriptive only.
//!
//! Supported for verification: Django `pbkdf2_sha256` / `pbkdf2_sha1` /
//! salted+unsalted `sha1` / `md5`, passlib `$pbkdf2-sha1$` /
//! `$pbkdf2-sha256$` / `$pbkdf2-sha512$`, LDAP `{MD5}` `{SMD5}` `{SHA}`
//! `{SSHA}` `{SHA256}` `{SSHA256}` `{SHA512}` `{SSHA512}` (plus a
//! `{CRYPT}` wrapper), phpass `$P$`/`$H$`, md5crypt `$1$` (incl. Cisco
//! type 5), Apache `$apr1$`, sha256crypt `$5$`, sha512crypt `$6$`,
//! unsalted hex MD5/SHA-1/SHA-256/SHA-512, and MySQL 4.1 `*…`.
//!
//! bcrypt, Argon2, scrypt, yescrypt and sha1-crypt hashes are
//! *identified* (so routing/`needs_update` work) but verification is
//! left to their dedicated crates; [`verify`] returns
//! [`Error::Unsupported`] for them, and [`verify_and_update`] therefore
//! errors on them too — route modern hashes to their own crates first.
//!
//! # Security notes
//!
//! * Checksum comparison is constant-time over the decoded checksum
//!   bytes (equal lengths only). Overall verification time is *not*
//!   constant: it reveals the scheme and its stored cost, malformed and
//!   over-cap hashes fail fast, and a wrong password costs the same KDF
//!   work as a right one only within one scheme. Do not expose which
//!   error occurred to the client.
//! * Password length and stored iteration counts are capped by
//!   [`Policy`] before any KDF work runs, so neither a huge password
//!   (sha-crypt work grows quadratically with password length) nor a
//!   planted high-cost hash can turn one login attempt into a denial of
//!   service. The caps bound a single attempt, not a flood: still
//!   rate-limit login attempts per account and per source.
//! * When the account does not exist, run a dummy verification against
//!   a fixed modern hash of comparable cost before replying, so response
//!   timing does not reveal whether the account exists.
//! * This crate borrows the password and does not retain it, but it
//!   cannot wipe the caller's buffer or every internal copy. Keep the
//!   password in a buffer you zeroize after use (e.g. the `zeroize`
//!   crate) and avoid logging it or the stored hash.
//!
//! ```
//! use legacy_password_verify::{identify, needs_update, verify, Scheme};
//!
//! let stored = "$1$syntheti$66x8tRkyybeg1zZgzkDxv/"; // md5crypt
//! assert_eq!(identify(stored).unwrap().scheme, Scheme::Md5Crypt);
//! assert!(verify(b"synthetic-test-password", stored).unwrap());
//! assert!(needs_update(stored)); // rehash with Argon2id on login
//! ```

#![forbid(unsafe_code)]

mod crypt;
mod encoding;

use encoding::{
    ab64_decode, b64_decode, hex_decode, is_crypt_b64, is_hex, itoa64_index, phc_b64_decode,
};
use hmac::Hmac;
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;

/// A recognised password-hash scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scheme {
    DjangoPbkdf2Sha256,
    DjangoPbkdf2Sha1,
    DjangoSaltedSha1,
    DjangoSaltedMd5,
    DjangoUnsaltedSha1,
    DjangoUnsaltedMd5,
    Pbkdf2Sha1,
    Pbkdf2Sha256,
    Pbkdf2Sha512,
    LdapMd5,
    LdapSaltedMd5,
    LdapSha1,
    LdapSaltedSha1,
    LdapSha256,
    LdapSaltedSha256,
    LdapSha512,
    LdapSaltedSha512,
    Phpass,
    Md5Crypt,
    Apr1Crypt,
    Sha256Crypt,
    Sha512Crypt,
    HexMd5,
    HexSha1,
    HexSha256,
    HexSha512,
    Mysql41,
    /// Identified only; verify with the `bcrypt` crate.
    Bcrypt,
    /// Identified only; verify with the `argon2` crate.
    Argon2,
    /// Identified only; verify with the `scrypt` crate.
    Scrypt,
    /// Identified only.
    Yescrypt,
    /// Identified only (`$sha1$…`, passlib sha1_crypt).
    Sha1Crypt,
}

impl Scheme {
    /// Passlib-style scheme name.
    pub fn name(self) -> &'static str {
        use Scheme::*;
        match self {
            DjangoPbkdf2Sha256 => "django_pbkdf2_sha256",
            DjangoPbkdf2Sha1 => "django_pbkdf2_sha1",
            DjangoSaltedSha1 => "django_salted_sha1",
            DjangoSaltedMd5 => "django_salted_md5",
            DjangoUnsaltedSha1 => "django_unsalted_sha1",
            DjangoUnsaltedMd5 => "django_unsalted_md5",
            Pbkdf2Sha1 => "pbkdf2_sha1",
            Pbkdf2Sha256 => "pbkdf2_sha256",
            Pbkdf2Sha512 => "pbkdf2_sha512",
            LdapMd5 => "ldap_md5",
            LdapSaltedMd5 => "ldap_salted_md5",
            LdapSha1 => "ldap_sha1",
            LdapSaltedSha1 => "ldap_salted_sha1",
            LdapSha256 => "ldap_sha256",
            LdapSaltedSha256 => "ldap_salted_sha256",
            LdapSha512 => "ldap_sha512",
            LdapSaltedSha512 => "ldap_salted_sha512",
            Phpass => "phpass",
            Md5Crypt => "md5_crypt",
            Apr1Crypt => "apr_md5_crypt",
            Sha256Crypt => "sha256_crypt",
            Sha512Crypt => "sha512_crypt",
            HexMd5 => "hex_md5",
            HexSha1 => "hex_sha1",
            HexSha256 => "hex_sha256",
            HexSha512 => "hex_sha512",
            Mysql41 => "mysql41",
            Bcrypt => "bcrypt",
            Argon2 => "argon2",
            Scrypt => "scrypt",
            Yescrypt => "yescrypt",
            Sha1Crypt => "sha1_crypt",
        }
    }

    /// Whether [`verify`] can check this scheme (false = identified only).
    pub fn is_verifiable(self) -> bool {
        !matches!(
            self,
            Scheme::Bcrypt | Scheme::Argon2 | Scheme::Scrypt | Scheme::Yescrypt | Scheme::Sha1Crypt
        )
    }

    /// Exact decoded checksum length for the PBKDF2 schemes, else `None`.
    fn pbkdf2_digest_len(self) -> Option<usize> {
        match self {
            Scheme::DjangoPbkdf2Sha1 | Scheme::Pbkdf2Sha1 => Some(20),
            Scheme::DjangoPbkdf2Sha256 | Scheme::Pbkdf2Sha256 => Some(32),
            Scheme::Pbkdf2Sha512 => Some(64),
            _ => None,
        }
    }
}

/// What [`identify`] learned about a stored hash. Identification is by
/// shape only; a recognised shape is not proof the fields are valid —
/// [`verify`] and [`needs_update`] validate them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HashInfo {
    pub scheme: Scheme,
    /// Iteration count where the format carries one (PBKDF2 rounds,
    /// sha-crypt rounds, phpass `2^rounds`, bcrypt cost). `None` for
    /// fixed-cost schemes and for unparseable counts. For phpass this is
    /// the exponent, as stored. Counts above `u32::MAX` saturate.
    pub rounds: Option<u32>,
}

/// Cost policy: rehash thresholds and denial-of-service caps.
///
/// Construct with `Policy::default()` and adjust fields; the struct is
/// `#[non_exhaustive]` so new thresholds can be added without breaking
/// callers.
///
/// ```
/// use legacy_password_verify::Policy;
///
/// let mut policy = Policy::default();
/// policy.max_password_len = 512;
/// assert_eq!(policy.min_bcrypt_cost, 12);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy {
    /// PBKDF2-HMAC-SHA256 below this many rounds needs an update.
    pub min_pbkdf2_sha256_rounds: u32,
    /// PBKDF2-HMAC-SHA512 below this many rounds needs an update.
    pub min_pbkdf2_sha512_rounds: u32,
    /// bcrypt below this cost needs an update.
    pub min_bcrypt_cost: u32,
    /// Refuse to verify PBKDF2 hashes above this many rounds.
    pub max_pbkdf2_rounds: u32,
    /// Refuse to verify sha256crypt/sha512crypt above this many rounds.
    pub max_sha_crypt_rounds: u32,
    /// Refuse to verify phpass above this iteration exponent (2^n MD5s).
    pub max_phpass_log2: u32,
    /// Refuse passwords longer than this many bytes, for every scheme,
    /// before any other work. sha-crypt cost grows quadratically with
    /// password length, so an uncapped password is a denial-of-service
    /// vector even with capped rounds.
    pub max_password_len: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            // OWASP Password Storage Cheat Sheet minimums.
            min_pbkdf2_sha256_rounds: 600_000,
            min_pbkdf2_sha512_rounds: 210_000,
            min_bcrypt_cost: 12,
            // DoS caps: roughly a second or less of KDF work per attempt
            // on current hardware. Raise them only if your stored hashes
            // legitimately exceed them, and rate-limit logins regardless.
            max_pbkdf2_rounds: 2_000_000,
            max_sha_crypt_rounds: 500_000,
            max_phpass_log2: 17,
            max_password_len: 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// No scheme matches the shape of this string.
    UnknownScheme,
    /// A scheme matched but the fields are not well-formed.
    Malformed(&'static str),
    /// Identified, but verification belongs to a dedicated crate.
    Unsupported(Scheme),
    /// Stored iteration count exceeds the policy cap; not verified.
    /// `rounds` saturates at `u32::MAX` for counts that overflow `u32`.
    ExcessiveCost { scheme: Scheme, rounds: u32 },
    /// Password exceeds the policy length cap; not verified. Checked
    /// before the hash is even identified, for every scheme.
    PasswordTooLong { len: usize, max: usize },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnknownScheme => write!(f, "unrecognised password hash format"),
            Error::Malformed(why) => write!(f, "malformed password hash: {why}"),
            Error::Unsupported(s) => {
                write!(
                    f,
                    "{} hashes are identified but not verified here",
                    s.name()
                )
            }
            Error::ExcessiveCost { scheme, rounds } => write!(
                f,
                "{} hash claims {rounds} rounds, above the policy cap",
                scheme.name()
            ),
            Error::PasswordTooLong { len, max } => {
                write!(f, "password of {len} bytes exceeds the {max}-byte cap")
            }
        }
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Parse a decimal rounds field. Digits only; the value saturates
/// instead of overflowing, so an absurd count is reported as
/// [`Error::ExcessiveCost`] by callers rather than as malformed.
fn parse_rounds_field(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut value: u64 = 0;
    for c in s.bytes() {
        value = value.saturating_mul(10).saturating_add(u64::from(c - b'0'));
    }
    Some(value)
}

fn rounds_saturating(s: &str) -> Option<u32> {
    parse_rounds_field(s).map(|v| v.min(u64::from(u32::MAX)) as u32)
}

/// Strip `{CRYPT}` wrappers (possibly nested) from a hash.
fn unwrap_crypt(mut h: &str) -> &str {
    while let Some(rest) = h.strip_prefix('{') {
        if rest.len() >= 6 && rest[..6].eq_ignore_ascii_case("CRYPT}") {
            h = &rest[6..];
        } else {
            break;
        }
    }
    h
}

/// Identify the scheme of a stored hash from its shape alone.
/// Returns `None` for anything unrecognised (including plaintext and
/// bare DES crypt, which cannot be told apart from random strings).
/// Shape only: `$argon2id$garbage` identifies as Argon2 here, but
/// [`needs_update`] parses and validates the parameters before trusting
/// a modern scheme, and [`verify`] validates every field it uses.
pub fn identify(hash: &str) -> Option<HashInfo> {
    let info = |scheme, rounds| Some(HashInfo { scheme, rounds });
    let h = hash.trim();
    if h.is_empty() || h.len() > 1024 {
        return None;
    }
    if let Some(rest) = h.strip_prefix('{') {
        let (name, body) = rest.split_once('}')?;
        let scheme = match name.to_ascii_uppercase().as_str() {
            "MD5" => Scheme::LdapMd5,
            "SMD5" => Scheme::LdapSaltedMd5,
            "SHA" | "SHA1" => Scheme::LdapSha1,
            "SSHA" | "SSHA1" => Scheme::LdapSaltedSha1,
            "SHA256" => Scheme::LdapSha256,
            "SSHA256" => Scheme::LdapSaltedSha256,
            "SHA512" => Scheme::LdapSha512,
            "SSHA512" => Scheme::LdapSaltedSha512,
            "CRYPT" => return identify(body),
            _ => return None,
        };
        return info(scheme, None);
    }
    for (prefix, scheme) in [
        ("pbkdf2_sha256$", Scheme::DjangoPbkdf2Sha256),
        ("pbkdf2_sha1$", Scheme::DjangoPbkdf2Sha1),
        ("sha1$", Scheme::DjangoSaltedSha1),
        ("md5$", Scheme::DjangoSaltedMd5),
    ] {
        if let Some(rest) = h.strip_prefix(prefix) {
            let rounds = match scheme {
                Scheme::DjangoPbkdf2Sha256 | Scheme::DjangoPbkdf2Sha1 => {
                    rest.split('$').next().and_then(rounds_saturating)
                }
                _ => None,
            };
            let scheme = match (scheme, rest.starts_with('$')) {
                (Scheme::DjangoSaltedSha1, true) => Scheme::DjangoUnsaltedSha1,
                (Scheme::DjangoSaltedMd5, true) => Scheme::DjangoUnsaltedMd5,
                (s, _) => s,
            };
            return info(scheme, rounds);
        }
    }
    if let Some(stripped) = h.strip_prefix('$') {
        let mut parts = stripped.splitn(2, '$');
        let id = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        return match id {
            "1" => info(Scheme::Md5Crypt, None),
            "apr1" => info(Scheme::Apr1Crypt, None),
            "5" | "6" => {
                let rounds = match rest.strip_prefix("rounds=") {
                    Some(r) => r.split('$').next().and_then(rounds_saturating),
                    None => Some(5000),
                };
                info(
                    if id == "5" {
                        Scheme::Sha256Crypt
                    } else {
                        Scheme::Sha512Crypt
                    },
                    rounds,
                )
            }
            "P" | "H" => {
                let log2 = h.as_bytes().get(3).and_then(|&c| itoa64_index(c));
                info(Scheme::Phpass, log2)
            }
            "pbkdf2" | "pbkdf2-sha1" => info(Scheme::Pbkdf2Sha1, first_field_rounds(rest)),
            "pbkdf2-sha256" => info(Scheme::Pbkdf2Sha256, first_field_rounds(rest)),
            "pbkdf2-sha512" => info(Scheme::Pbkdf2Sha512, first_field_rounds(rest)),
            "2" | "2a" | "2b" | "2x" | "2y" => info(
                Scheme::Bcrypt,
                rest.split('$').next().and_then(rounds_saturating),
            ),
            "argon2i" | "argon2d" | "argon2id" => info(Scheme::Argon2, None),
            "scrypt" | "7" => info(Scheme::Scrypt, None),
            "y" => info(Scheme::Yescrypt, None),
            "sha1" => info(Scheme::Sha1Crypt, first_field_rounds(rest)),
            _ => None,
        };
    }
    if h.len() == 41 && h.starts_with('*') && is_hex(&h[1..]) {
        return info(Scheme::Mysql41, None);
    }
    if is_hex(h) {
        return match h.len() {
            32 => info(Scheme::HexMd5, None),
            40 => info(Scheme::HexSha1, None),
            64 => info(Scheme::HexSha256, None),
            128 => info(Scheme::HexSha512, None),
            _ => None,
        };
    }
    None
}

fn first_field_rounds(rest: &str) -> Option<u32> {
    rest.split('$').next().and_then(rounds_saturating)
}

/// Whether a stored hash should be replaced after a successful login,
/// under the default [`Policy`].
///
/// Unknown or unparseable formats return `true`: a modern prefix is
/// never trusted on shape alone. Argon2id, scrypt, yescrypt, bcrypt and
/// PBKDF2 hashes return `false` only when their parameters parse,
/// validate, and meet the policy/OWASP minimums (Argon2id `m>=19456,
/// t>=2` or `m>=47104`; scrypt `ln>=17, r>=8`, or `ln>=16, r>=8, p>=2`;
/// bcrypt cost and PBKDF2 rounds per [`Policy`]). Every legacy scheme
/// returns `true`.
///
/// ```
/// use legacy_password_verify::needs_update;
///
/// assert!(needs_update("$argon2id$garbage"));
/// assert!(needs_update("$2b$04$abcdefghijklmnopqrstuu"));
/// assert!(!needs_update(
///     "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
/// ));
/// ```
pub fn needs_update(hash: &str) -> bool {
    needs_update_with(hash, &Policy::default())
}

pub fn needs_update_with(hash: &str, policy: &Policy) -> bool {
    let h = unwrap_crypt(hash.trim());
    let Some(info) = identify(h) else {
        return true;
    };
    match info.scheme {
        Scheme::Argon2 => !argon2_is_strong(h),
        Scheme::Scrypt => !scrypt_is_strong(h),
        Scheme::Yescrypt => !yescrypt_is_well_formed(h),
        Scheme::Bcrypt => match bcrypt_cost(h) {
            Some(cost) => cost < policy.min_bcrypt_cost,
            None => true,
        },
        Scheme::DjangoPbkdf2Sha256 | Scheme::Pbkdf2Sha256 => {
            !pbkdf2_is_strong(h, info.scheme, policy.min_pbkdf2_sha256_rounds, policy)
        }
        Scheme::Pbkdf2Sha512 => {
            !pbkdf2_is_strong(h, info.scheme, policy.min_pbkdf2_sha512_rounds, policy)
        }
        // PBKDF2-HMAC-SHA1 has no OWASP-approved minimum; always replace.
        _ => true,
    }
}

/// Parse and validate a PBKDF2 hash without doing the KDF work.
/// Returns `(rounds, salt, expected_checksum)`. The checksum must decode
/// to exactly the digest length and the salt must be non-empty, so a
/// truncated checksum can never verify by luck.
fn parse_pbkdf2(h: &str, scheme: Scheme, policy: &Policy) -> Result<(u32, Vec<u8>, Vec<u8>)> {
    let digest_len = scheme
        .pbkdf2_digest_len()
        .expect("parse_pbkdf2 called with a PBKDF2 scheme");
    let fields: Vec<&str> = h.split('$').collect();
    let (rounds_s, salt, expected) = match scheme {
        Scheme::DjangoPbkdf2Sha256 | Scheme::DjangoPbkdf2Sha1 => {
            // pbkdf2_sha256$rounds$salt$base64-checksum
            if fields.len() != 4 {
                return Err(Error::Malformed("django pbkdf2 fields"));
            }
            let expected =
                b64_decode(fields[3]).ok_or(Error::Malformed("django pbkdf2 checksum base64"))?;
            (fields[1], fields[2].as_bytes().to_vec(), expected)
        }
        _ => {
            // $pbkdf2-sha256$rounds$ab64-salt$ab64-checksum
            if fields.len() != 5 || !fields[0].is_empty() {
                return Err(Error::Malformed("pbkdf2 fields"));
            }
            let salt = ab64_decode(fields[3]).ok_or(Error::Malformed("pbkdf2 salt base64"))?;
            let expected =
                ab64_decode(fields[4]).ok_or(Error::Malformed("pbkdf2 checksum base64"))?;
            (fields[2], salt, expected)
        }
    };
    let rounds = parse_rounds_field(rounds_s).ok_or(Error::Malformed("pbkdf2 rounds"))?;
    if rounds == 0 {
        return Err(Error::Malformed("pbkdf2 rounds must be positive"));
    }
    if rounds > u64::from(policy.max_pbkdf2_rounds) {
        return Err(Error::ExcessiveCost {
            scheme,
            rounds: rounds.min(u64::from(u32::MAX)) as u32,
        });
    }
    if salt.is_empty() {
        return Err(Error::Malformed("pbkdf2 salt must not be empty"));
    }
    if expected.len() != digest_len {
        return Err(Error::Malformed("pbkdf2 checksum length"));
    }
    Ok((rounds as u32, salt, expected))
}

fn pbkdf2_is_strong(h: &str, scheme: Scheme, min_rounds: u32, policy: &Policy) -> bool {
    match parse_pbkdf2(h, scheme, policy) {
        Ok((rounds, _, _)) => rounds >= min_rounds,
        Err(_) => false,
    }
}

/// Validated bcrypt cost, or `None` if the string is not a well-formed
/// `$2[abxy]$<cost>$<53 chars>` bcrypt hash.
fn bcrypt_cost(h: &str) -> Option<u32> {
    // $2b$12$ + 22-char salt + 31-char checksum, bcrypt base64 alphabet.
    let rest = h.strip_prefix('$')?;
    let (variant, rest) = rest.split_once('$')?;
    if !matches!(variant, "2" | "2a" | "2b" | "2x" | "2y") {
        return None;
    }
    let (cost_s, body) = rest.split_once('$')?;
    if cost_s.len() != 2 || !cost_s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let cost: u32 = cost_s.parse().ok()?;
    if !(4..=31).contains(&cost) {
        return None;
    }
    if body.len() != 53
        || !body
            .bytes()
            .all(|c| c == b'.' || c == b'/' || c.is_ascii_alphanumeric())
    {
        return None;
    }
    Some(cost)
}

/// Whether an Argon2 PHC string parses, validates, and meets the OWASP
/// minimums for Argon2id. Argon2i/d, version 16, weak parameters, and
/// anything unparseable all need an update.
fn argon2_is_strong(h: &str) -> bool {
    let fields: Vec<&str> = h.split('$').collect();
    // ["", variant, "v=19", "m=..,t=..,p=..", salt, hash]; the v= field
    // is optional in the PHC format and its absence means version 16.
    let (variant, version, params, salt, hash) = match fields.as_slice() {
        ["", variant, params, salt, hash] => (*variant, None, *params, *salt, *hash),
        ["", variant, version, params, salt, hash] => {
            (*variant, Some(*version), *params, *salt, *hash)
        }
        _ => return false,
    };
    if variant != "argon2id" || version != Some("v=19") {
        return false;
    }
    let (mut m, mut t, mut p) = (None, None, None);
    for part in params.split(',') {
        let Some((key, value)) = part.split_once('=') else {
            return false;
        };
        let Some(value) = parse_rounds_field(value) else {
            return false;
        };
        let slot = match key {
            "m" => &mut m,
            "t" => &mut t,
            "p" => &mut p,
            _ => return false,
        };
        if slot.is_some() {
            return false;
        }
        *slot = Some(value);
    }
    let (Some(m), Some(t), Some(p)) = (m, t, p) else {
        return false;
    };
    // Sane bounds: a hash claiming terabytes or a million passes is not
    // a usable credential, whatever its prefix says.
    if m == 0 || m > 4_194_304 || t == 0 || t > 1000 || p == 0 || p > 256 {
        return false;
    }
    let (Some(salt), Some(hash)) = (phc_b64_decode(salt), phc_b64_decode(hash)) else {
        return false;
    };
    if salt.len() < 4 || hash.len() < 16 {
        return false;
    }
    (m >= 19_456 && t >= 2) || m >= 47_104
}

/// Whether a scrypt hash parses, validates, and meets the OWASP
/// minimums. Handles the PHC/passlib `$scrypt$ln=..,r=..,p=..$…` form
/// and the libxcrypt `$7$…` form (log2(N), r, and p encoded in the
/// crypt alphabet, followed by the raw salt characters).
fn scrypt_is_strong(h: &str) -> bool {
    if let Some(rest) = h.strip_prefix("$7$") {
        // $7$<11-char params><salt>$<43-char checksum>: log2(N) in one
        // crypt-alphabet char, then r and p in five chars each
        // (little-endian), then the salt as raw characters (libxcrypt
        // writes 22, libsodium 43; 0-64 accepted).
        let Some((params_salt, checksum)) = rest.rsplit_once('$') else {
            return false;
        };
        if checksum.len() != 43 || !is_crypt_b64(checksum) {
            return false;
        }
        // 32 checksum bytes in 43 chars: the last char carries only
        // the top 2 bits, so a canonical spelling has index <= 3.
        if checksum.bytes().last().and_then(itoa64_index) > Some(3) {
            return false;
        }
        if params_salt.len() < 11 || params_salt.len() > 75 || !is_crypt_b64(params_salt) {
            return false;
        }
        let decode5 = |s: &str| -> Option<u32> {
            let mut value: u32 = 0;
            for (i, c) in s.bytes().enumerate() {
                value |= itoa64_index(c)? << (6 * i);
            }
            Some(value)
        };
        let (Some(log_n), Some(r), Some(p)) = (
            params_salt.bytes().next().and_then(itoa64_index),
            decode5(&params_salt[1..6]),
            decode5(&params_salt[6..11]),
        ) else {
            return false;
        };
        if r == 0 || r > 1024 || p == 0 || p > 1024 {
            return false;
        }
        return r >= 8 && (log_n >= 17 || (log_n >= 16 && p >= 2));
    }
    let fields: Vec<&str> = h.split('$').collect();
    let ["", "scrypt", params, salt, hash] = fields.as_slice() else {
        return false;
    };
    let (mut ln, mut r, mut p) = (None, None, None);
    for part in params.split(',') {
        let Some((key, value)) = part.split_once('=') else {
            return false;
        };
        let Some(value) = parse_rounds_field(value) else {
            return false;
        };
        let slot = match key {
            "ln" => &mut ln,
            "r" => &mut r,
            "p" => &mut p,
            _ => return false,
        };
        if slot.is_some() {
            return false;
        }
        *slot = Some(value);
    }
    let (Some(ln), Some(r), Some(p)) = (ln, r, p) else {
        return false;
    };
    if ln == 0 || ln > 63 || r == 0 || r > 1024 || p == 0 || p > 1024 {
        return false;
    }
    let (Some(salt), Some(hash)) = (phc_b64_decode(salt), phc_b64_decode(hash)) else {
        return false;
    };
    if salt.len() < 4 || hash.len() < 16 {
        return false;
    }
    r >= 8 && (ln >= 17 || (ln >= 16 && p >= 2))
}

/// Structural validation for yescrypt `$y$<params>$<salt>$<checksum>`.
/// The parameter encoding is not decoded, so a well-formed but weak
/// yescrypt hash is not flagged; anything malformed is.
fn yescrypt_is_well_formed(h: &str) -> bool {
    let fields: Vec<&str> = h.split('$').collect();
    let ["", "y", params, salt, checksum] = fields.as_slice() else {
        return false;
    };
    !params.is_empty()
        && params.len() <= 16
        && is_crypt_b64(params)
        && salt.len() >= 4
        && salt.len() <= 64
        && is_crypt_b64(salt)
        && checksum.len() >= 22
        && checksum.len() <= 86
        && is_crypt_b64(checksum)
}

/// Verify `password` against a stored legacy hash (default [`Policy`]).
/// `Ok(false)` is a wrong password; malformed/unknown/unsupported,
/// over-cap, and over-long-password cases are errors, never silently
/// `false`.
///
/// ```
/// use legacy_password_verify::{verify, Error};
///
/// let stored = "$1$syntheti$66x8tRkyybeg1zZgzkDxv/";
/// assert_eq!(verify(b"synthetic-test-password", stored), Ok(true));
/// assert_eq!(verify(b"wrong", stored), Ok(false));
/// assert!(matches!(
///     verify(&vec![b'x'; 2048], stored),
///     Err(Error::PasswordTooLong { .. })
/// ));
/// ```
pub fn verify(password: &[u8], hash: &str) -> Result<bool> {
    verify_with(password, hash, &Policy::default())
}

pub fn verify_with(password: &[u8], hash: &str, policy: &Policy) -> Result<bool> {
    if password.len() > policy.max_password_len {
        return Err(Error::PasswordTooLong {
            len: password.len(),
            max: policy.max_password_len,
        });
    }
    let h = unwrap_crypt(hash.trim());
    let info = identify(h).ok_or(Error::UnknownScheme)?;
    if !info.scheme.is_verifiable() {
        return Err(Error::Unsupported(info.scheme));
    }
    match info.scheme {
        Scheme::DjangoPbkdf2Sha256
        | Scheme::DjangoPbkdf2Sha1
        | Scheme::Pbkdf2Sha1
        | Scheme::Pbkdf2Sha256
        | Scheme::Pbkdf2Sha512 => {
            let (rounds, salt, expected) = parse_pbkdf2(h, info.scheme, policy)?;
            Ok(pbkdf2_check(
                info.scheme,
                password,
                &salt,
                rounds,
                &expected,
            ))
        }
        Scheme::DjangoSaltedSha1 | Scheme::DjangoUnsaltedSha1 => django_salted::<Sha1>(password, h),
        Scheme::DjangoSaltedMd5 | Scheme::DjangoUnsaltedMd5 => django_salted::<Md5>(password, h),
        Scheme::LdapMd5 => ldap::<Md5>(password, h, false),
        Scheme::LdapSaltedMd5 => ldap::<Md5>(password, h, true),
        Scheme::LdapSha1 => ldap::<Sha1>(password, h, false),
        Scheme::LdapSaltedSha1 => ldap::<Sha1>(password, h, true),
        Scheme::LdapSha256 => ldap::<Sha256>(password, h, false),
        Scheme::LdapSaltedSha256 => ldap::<Sha256>(password, h, true),
        Scheme::LdapSha512 => ldap::<Sha512>(password, h, false),
        Scheme::LdapSaltedSha512 => ldap::<Sha512>(password, h, true),
        Scheme::Phpass => phpass(password, h, policy),
        Scheme::Md5Crypt => md5_crypt(password, h, "$1$"),
        Scheme::Apr1Crypt => md5_crypt(password, h, "$apr1$"),
        Scheme::Sha256Crypt => sha_crypt(password, h, true, policy),
        Scheme::Sha512Crypt => sha_crypt(password, h, false, policy),
        Scheme::HexMd5 => Ok(ct_eq(&digest::<Md5>(password), &hex_field(h)?)),
        Scheme::HexSha1 => Ok(ct_eq(&digest::<Sha1>(password), &hex_field(h)?)),
        Scheme::HexSha256 => Ok(ct_eq(&digest::<Sha256>(password), &hex_field(h)?)),
        Scheme::HexSha512 => Ok(ct_eq(&digest::<Sha512>(password), &hex_field(h)?)),
        Scheme::Mysql41 => {
            let inner = digest::<Sha1>(password);
            Ok(ct_eq(&digest::<Sha1>(&inner), &hex_field(&h[1..])?))
        }
        Scheme::Bcrypt | Scheme::Argon2 | Scheme::Scrypt | Scheme::Yescrypt | Scheme::Sha1Crypt => {
            unreachable!("checked is_verifiable above")
        }
    }
}

/// Outcome of [`verify_and_update`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyOutcome {
    pub scheme: Scheme,
    pub valid: bool,
    pub needs_update: bool,
    /// Replacement hash from the caller's rehash closure; present only
    /// when the password was valid and the old hash needed an update.
    pub new_hash: Option<String>,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum MigrateError<E> {
    Verify(Error),
    Rehash(E),
}

impl<E: std::fmt::Display> std::fmt::Display for MigrateError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MigrateError::Verify(e) => write!(f, "{e}"),
            MigrateError::Rehash(e) => write!(f, "rehash failed: {e}"),
        }
    }
}

impl<E: std::fmt::Debug + std::fmt::Display> std::error::Error for MigrateError<E> {}

/// Verify, and if the password is correct and the stored hash is due
/// for replacement, call `rehash` (e.g. Argon2id via the `argon2`
/// crate) to produce the hash to store instead. `rehash` is not called
/// on a wrong password or when no update is needed.
///
/// Only schemes this crate can verify are accepted: a bcrypt/Argon2/
/// scrypt/yescrypt/sha1-crypt hash returns
/// `MigrateError::Verify(Error::Unsupported(..))` without calling
/// `rehash`, even if it also needs an update. Route those to their
/// dedicated crates (and apply the same needs-update check there).
///
/// ```
/// use legacy_password_verify::verify_and_update;
///
/// let stored = "$1$syntheti$66x8tRkyybeg1zZgzkDxv/"; // md5crypt
/// let out = verify_and_update(b"synthetic-test-password", stored, |_| {
///     Ok::<_, String>("$argon2id$replacement".into())
/// })
/// .unwrap();
/// assert!(out.valid && out.needs_update);
/// assert_eq!(out.new_hash.as_deref(), Some("$argon2id$replacement"));
/// ```
pub fn verify_and_update<E>(
    password: &[u8],
    hash: &str,
    rehash: impl FnOnce(&[u8]) -> std::result::Result<String, E>,
) -> std::result::Result<VerifyOutcome, MigrateError<E>> {
    verify_and_update_with(password, hash, &Policy::default(), rehash)
}

pub fn verify_and_update_with<E>(
    password: &[u8],
    hash: &str,
    policy: &Policy,
    rehash: impl FnOnce(&[u8]) -> std::result::Result<String, E>,
) -> std::result::Result<VerifyOutcome, MigrateError<E>> {
    let scheme = identify(hash)
        .map(|i| i.scheme)
        .ok_or(MigrateError::Verify(Error::UnknownScheme))?;
    let valid = verify_with(password, hash, policy).map_err(MigrateError::Verify)?;
    let update = needs_update_with(hash, policy);
    let new_hash = if valid && update {
        Some(rehash(password).map_err(MigrateError::Rehash)?)
    } else {
        None
    };
    Ok(VerifyOutcome {
        scheme,
        valid,
        needs_update: update,
        new_hash,
    })
}

// ---- scheme implementations ----

fn digest<D: Digest>(data: &[u8]) -> Vec<u8> {
    D::digest(data).to_vec()
}

fn hex_field(s: &str) -> Result<Vec<u8>> {
    hex_decode(s).ok_or(Error::Malformed("checksum is not hex"))
}

fn pbkdf2_check(
    scheme: Scheme,
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    expected: &[u8],
) -> bool {
    let mut out = vec![0u8; expected.len()];
    let ok = match scheme {
        Scheme::DjangoPbkdf2Sha1 | Scheme::Pbkdf2Sha1 => {
            pbkdf2::pbkdf2::<Hmac<Sha1>>(password, salt, rounds, &mut out)
        }
        Scheme::Pbkdf2Sha512 => pbkdf2::pbkdf2::<Hmac<Sha512>>(password, salt, rounds, &mut out),
        _ => pbkdf2::pbkdf2::<Hmac<Sha256>>(password, salt, rounds, &mut out),
    };
    ok.is_ok() && ct_eq(&out, expected)
}

fn django_salted<D: Digest>(password: &[u8], h: &str) -> Result<bool> {
    // sha1$salt$hex / md5$salt$hex, salt empty for the unsalted forms.
    // Digest input is salt bytes followed by password bytes.
    let mut fields = h.split('$');
    let _name = fields.next();
    let salt = fields.next().ok_or(Error::Malformed("django salt"))?;
    let checksum = fields.next().ok_or(Error::Malformed("django checksum"))?;
    if fields.next().is_some() {
        return Err(Error::Malformed("django extra field"));
    }
    let expected = hex_field(checksum)?;
    if expected.len() != <D as Digest>::output_size() {
        return Err(Error::Malformed("django checksum length"));
    }
    let mut hasher = D::new();
    hasher.update(salt.as_bytes());
    hasher.update(password);
    Ok(ct_eq(&hasher.finalize(), &expected))
}

fn ldap<D: Digest>(password: &[u8], h: &str, salted: bool) -> Result<bool> {
    // {SSHA}base64(digest || salt); unsalted {SHA}base64(digest).
    // Digest input is password followed by salt (opposite order from
    // Django's salted schemes).
    let (_, body) = h.split_once('}').ok_or(Error::Malformed("ldap prefix"))?;
    let raw = b64_decode(body).ok_or(Error::Malformed("ldap base64"))?;
    let digest_len = <D as Digest>::output_size();
    if raw.len() < digest_len || (!salted && raw.len() != digest_len) {
        return Err(Error::Malformed("ldap checksum length"));
    }
    if salted && raw.len() == digest_len {
        // A salted scheme with a zero-length salt is just the unsalted
        // digest wearing a salted label; reject it as malformed.
        return Err(Error::Malformed("ldap salt must not be empty"));
    }
    let (expected, salt) = raw.split_at(digest_len);
    let mut hasher = D::new();
    hasher.update(password);
    hasher.update(salt);
    Ok(ct_eq(&hasher.finalize(), expected))
}

fn phpass(password: &[u8], h: &str, policy: &Policy) -> Result<bool> {
    // $P$<itoa64 log2 rounds><8-char salt><22-char checksum>
    let bytes = h.as_bytes();
    if bytes.len() != 34 || !h.is_ascii() {
        return Err(Error::Malformed("phpass length"));
    }
    let log2 = itoa64_index(bytes[3]).ok_or(Error::Malformed("phpass rounds char"))?;
    if log2 > policy.max_phpass_log2.min(30) {
        return Err(Error::ExcessiveCost {
            scheme: Scheme::Phpass,
            rounds: log2,
        });
    }
    if log2 < 7 {
        return Err(Error::Malformed("phpass rounds below format minimum"));
    }
    let salt = &h[4..12];
    let expected = &h[12..34];
    if !is_crypt_b64(salt) || !is_crypt_b64(expected) {
        return Err(Error::Malformed("phpass alphabet"));
    }
    let computed = crypt::phpass_checksum(password, log2, salt.as_bytes());
    Ok(ct_eq(computed.as_bytes(), expected.as_bytes()))
}

fn md5_crypt(password: &[u8], h: &str, magic: &str) -> Result<bool> {
    // $1$salt$22-char checksum; Cisco type 5 is this same format.
    // Salt is 0-8 crypt-alphabet chars (passlib/glibc allow an empty
    // salt): longer salts are rejected rather than silently
    // truncated, so each checksum has one accepted spelling.
    let rest = h
        .strip_prefix(magic)
        .ok_or(Error::Malformed("md5crypt prefix"))?;
    let (salt, checksum) = rest
        .split_once('$')
        .ok_or(Error::Malformed("md5crypt fields"))?;
    if salt.len() > 8
        || (!salt.is_empty() && !is_crypt_b64(salt))
        || checksum.len() != 22
        || !is_crypt_b64(checksum)
    {
        return Err(Error::Malformed("md5crypt salt/checksum"));
    }
    let computed = crypt::md5_crypt_checksum(password, magic, salt.as_bytes());
    Ok(ct_eq(computed.as_bytes(), checksum.as_bytes()))
}

fn sha_crypt(password: &[u8], h: &str, is256: bool, policy: &Policy) -> Result<bool> {
    // $5$[rounds=N$]salt$43-char / $6$[rounds=N$]salt$86-char
    let scheme = if is256 {
        Scheme::Sha256Crypt
    } else {
        Scheme::Sha512Crypt
    };
    let prefix = if is256 { "$5$" } else { "$6$" };
    let rest = h
        .strip_prefix(prefix)
        .ok_or(Error::Malformed("sha-crypt prefix"))?;
    let (rounds, rest) = match rest.strip_prefix("rounds=") {
        Some(r) => {
            let (n, tail) = r
                .split_once('$')
                .ok_or(Error::Malformed("sha-crypt rounds"))?;
            let n = parse_rounds_field(n).ok_or(Error::Malformed("sha-crypt rounds"))?;
            (n, tail)
        }
        None => (5000, rest),
    };
    if rounds > u64::from(policy.max_sha_crypt_rounds) {
        return Err(Error::ExcessiveCost {
            scheme,
            rounds: rounds.min(u64::from(u32::MAX)) as u32,
        });
    }
    // The SHA-crypt spec clamps rounds below 1000 up to 1000.
    let rounds = rounds.max(1000) as u32;
    let (salt, checksum) = rest
        .split_once('$')
        .ok_or(Error::Malformed("sha-crypt fields"))?;
    let want = if is256 { 43 } else { 86 };
    // Salt is 0-16 crypt-alphabet chars; empty is a valid spelling.
    if salt.len() > 16
        || (!salt.is_empty() && !is_crypt_b64(salt))
        || checksum.len() != want
        || !is_crypt_b64(checksum)
    {
        return Err(Error::Malformed("sha-crypt salt/checksum"));
    }
    let computed = if is256 {
        crypt::sha256_crypt_checksum(password, salt.as_bytes(), rounds)
    } else {
        crypt::sha512_crypt_checksum(password, salt.as_bytes(), rounds)
    };
    Ok(ct_eq(computed.as_bytes(), checksum.as_bytes()))
}
