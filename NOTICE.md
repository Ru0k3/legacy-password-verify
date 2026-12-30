# Notice

`legacy-password-verify` is an independent Rust crate. It is not affiliated
with, endorsed by, or derived from the Python passlib project; the name
is used descriptively, to say which stored-hash formats it can read.
It implements a subset of those formats only (see the README).

Provenance: the legacy constructions (md5crypt, apr1,
sha256crypt, sha512crypt, phpass) and the base64/hex/crypt-base64
codecs were implemented from their public format specifications, with
no passlib source code copied. Hash/HMAC/PBKDF2 primitives come from
the RustCrypto crates listed in `Cargo.toml`. The known-answer test
vectors use a synthetic password and were generated with passlib
1.9.6 in an isolated environment, except the `{SHA256}`/`{SHA512}`
LDAP and Django unsalted forms, which were built with Python
`hashlib` from their format specifications.

This crate is licensed under BSD-3-Clause; see `LICENSE`. The
copyright holder is Venkata Rama Krishna Dulam.
