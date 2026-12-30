# Changelog

## 0.1.1

- `needs_update` now decodes the full `$7$` scrypt parameter block
  (log2(N), r, and p) and accepts real salt lengths: libxcrypt writes
  a 22-character salt and libsodium 43, and both were wrongly flagged
  for replacement, while a weak r was wrongly accepted as strong.
- Empty-salt md5crypt (`$1$$…`) and sha-crypt (`$6$$…`) hashes now
  verify. glibc and passlib both produce that spelling; it was
  wrongly rejected as malformed.

## 0.1.0

- First release.
