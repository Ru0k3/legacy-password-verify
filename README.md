# legacy-password-verify

Verify old password hashes in Rust. Identify the scheme. Flag weak
hashes for replacement after a successful login.

It never creates a new legacy hash. It covers a subset of the formats
Python passlib can read. It is not affiliated with passlib. It is not
endorsed by passlib. See `NOTICE.md` for provenance.

```rust
use legacy_password_verify::{identify, needs_update, verify, Scheme};

let stored = "$1$syntheti$66x8tRkyybeg1zZgzkDxv/"; // md5crypt
assert_eq!(identify(stored).unwrap().scheme, Scheme::Md5Crypt);
assert!(verify(b"synthetic-test-password", stored).unwrap());
assert!(needs_update(stored)); // store an Argon2id hash instead
```

`verify_and_update(password, hash, rehash)` runs the login flow. It
verifies first. On success with a weak hash, it calls your rehash
closure. Your closure returns the replacement hash to store.

It accepts only schemes this crate can verify. A modern hash returns
`Error::Unsupported`. The closure is not called for those hashes.
Route bcrypt, Argon2, scrypt, and yescrypt to their own crates first.

## Verified schemes

- Django: `pbkdf2_sha256$`, `pbkdf2_sha1$`, `sha1$salt$`, `md5$salt$`.
- Django unsalted: `sha1$$` and `md5$$`.
- passlib PBKDF2: `$pbkdf2$`, `$pbkdf2-sha1$`, `$pbkdf2-sha256$`.
- passlib PBKDF2 also covers `$pbkdf2-sha512$`.
- LDAP: `{MD5}`, `{SMD5}`, `{SHA}`, `{SSHA}`.
- LDAP: `{SHA256}`, `{SSHA256}`, `{SHA512}`, `{SSHA512}`.
- LDAP `{CRYPT}` wraps a unix crypt hash.
- phpass: `$P$` and `$H$`, as used by WordPress and phpBB.
- unix crypt: `$1$` md5crypt and `$apr1$`.
- unix crypt: `$5$` sha256crypt and `$6$` sha512crypt.
- sha-crypt accepts an optional `rounds=` value.
- Cisco type 5 uses the md5crypt format.
- Unsalted hex: MD5, SHA-1, SHA-256, and SHA-512.
- MySQL 4.1 hashes start with `*`.

bcrypt, Argon2, scrypt, and yescrypt are identified only. sha1-crypt
is also identified only. Verification returns `Error::Unsupported`
for them. That still lets routing work over a mixed database.

Parsing is strict. PBKDF2 checksums must match the digest length.
PBKDF2 salts must not be empty. Salted LDAP hashes must carry a salt.
Crypt salts must use the crypt alphabet and fit the format length.
An empty md5crypt or sha-crypt salt is accepted, as glibc and
passlib produce it. Nothing is silently truncated.

Base64 must be canonical. Wrong padding is malformed. Non-zero unused
trailing bits are malformed. Omitted padding is accepted. sha-crypt
`rounds=` below 1000 is clamped to 1000. The SHA-crypt specification
requires that clamp.

## Not covered

Django wrappers for bcrypt, Argon2, and scrypt are not covered.
Django `pbkdf2_sha512$` is not covered. PHC-string PBKDF2 is not
covered. LDAP `{PBKDF2}` and `{ARGON2}` are not covered.

Atlassian and GRUB hashes are not covered. Cisco types other than 5
are not covered. Werkzeug hashes are not covered. DES crypt is not
covered. BSDi crypt is not covered.

Oracle hashes are not covered. MySQL 3.23 is not covered.
Postgres-MD5 needs the username, so it is not covered. Plaintext is
not covered.

Unknown formats identify as `None`. Verification fails with
`Error::UnknownScheme`. Unknown formats always need an update. New
passwords belong in Argon2id or bcrypt.

## When a hash needs an update

`needs_update` parses parameters before trusting any prefix. Anything
unparseable needs an update. A well-formed hash is left alone only
when it meets the minimums below.

- Argon2id v19: `m>=19456, t>=2`, or `m>=47104`.
- scrypt: `ln>=17, r>=8`, or `ln>=16, r>=8, p>=2`.
- bcrypt: cost at least 12.
- PBKDF2-HMAC-SHA256: at least 600,000 rounds.
- PBKDF2-HMAC-SHA512: at least 210,000 rounds.

Those minimums follow OWASP guidance. Yescrypt is checked only for
structure. Its parameter encoding is not decoded here. A weak but
well-formed yescrypt hash is not flagged.

Every legacy scheme needs replacement. Argon2i and Argon2d need
replacement. PBKDF2-HMAC-SHA1 always needs replacement. Thresholds
can be changed through `Policy`.

## Cost caps and timing

`verify` checks cost before doing any KDF work. Passwords over
`Policy::max_password_len` are refused. The default limit is 1024
bytes. It applies to every scheme. sha-crypt work grows with the
square of password length.

Stored iteration counts also have caps. The defaults are 2,000,000
PBKDF2 rounds and 500,000 sha-crypt rounds. The phpass default is
2^17 iterations. Over-cap hashes return `Error::ExcessiveCost`.
Over-long passwords return `Error::PasswordTooLong`.

Neither case returns a silent `false`. Raise a cap only for hashes
you really store. The caps bound one attempt. They do not stop a
flood. Rate-limit login attempts per account and per source.

Checksum comparison is constant-time. Overall verification time is
not constant. It reveals the scheme and its stored cost. Malformed
hashes fail fast. Do not expose the error kind to the client.

For a missing account, run a dummy verification first. Use a fixed
modern hash with similar cost. That keeps timing from revealing
whether the account exists.

This crate borrows the password. It does not retain it. It cannot
wipe your buffer. Zeroize the password after use. Never log the
password or the stored hash.

## Alternatives

`pwhash` covers the unix-crypt family only. It includes DES and
BSDi. It has no Django, LDAP, phpass, or PBKDF2 formats.

`djangohashers` covers Django hashers only. It can also create new
Django hashes. It does not cover the wider legacy set.

`password-hash` handles PHC strings and modern scheme traits. Pair
it with `argon2`, `bcrypt`, or `scrypt` for modern hashes.

This crate does one pass over a mixed legacy database. Identify,
verify, then decide whether to rehash.

## Dependencies and MSRV

Hash, HMAC, and PBKDF2 come from RustCrypto crates. They are
`md-5`, `sha1`, `sha2`, `hmac`, and `pbkdf2`. `subtle` handles
constant-time comparison. No hash primitive is hand-rolled here.

The legacy constructions are implemented from public specifications.
That covers md5crypt, sha-crypt, and phpass. The base64, hex, and
crypt-base64 codecs are also from their specifications. The crate
has `#![forbid(unsafe_code)]`. Minimum Rust version is 1.70.

## Licence

BSD-3-Clause. Copyright (c) 2026, Venkata Rama Krishna Dulam. See
`LICENSE` and `NOTICE.md`.
