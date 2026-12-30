//! Regression tests for the audit fixes: password-length cap, exact
//! PBKDF2 checksum lengths, validated `needs_update`, strict salt /
//! alphabet / base64-canonicality rules, cost-cap overflow handling,
//! and deterministic fuzz-ish malformed-input sweeps. Synthetic
//! passwords only.

use legacy_password_verify::{
    identify, needs_update, needs_update_with, verify, verify_and_update, verify_with, Error,
    Policy, Scheme,
};

const PW: &[u8] = b"synthetic-test-password";

#[test]
fn password_length_cap_applies_to_every_scheme() {
    let too_long = vec![b'x'; 1025];
    for hash in [
        "$1$syntheti$66x8tRkyybeg1zZgzkDxv/", // md5crypt
        "$6$syntheticsalt$Q8VHDIdaXy2OfGN/L5.iECMo56Fk322o42s3jKXD3b.Uxg.RlTVywM8vT7PgKh2vlOKoofCbLzZPItZEQ4tbP0",
        "pbkdf2_sha256$1000$syntheticsalt$2ulcJOCZ5WdHtQf5K01aTZEJU9zP1SWjU9I5ZRZVoW8=",
        "{SSHA}XhYTdYwtFbpV0DIuz76MTwq7hB5zeW50aGV0aWNzYWx0",
        "$P$BsynthetiJgiq0vH3B7tzS4dBu8zv7/",
        "5f7fc35ca08b43ac352a5bea4b4b68f9",
        "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW", // unsupported too
        "garbage",                                                      // unknown too
    ] {
        assert_eq!(
            verify(&too_long, hash),
            Err(Error::PasswordTooLong {
                len: 1025,
                max: 1024
            }),
            "{hash}"
        );
    }
    // Exactly at the cap is verified (and simply wrong here).
    assert_eq!(
        verify(&vec![b'x'; 1024], "5f7fc35ca08b43ac352a5bea4b4b68f9"),
        Ok(false)
    );
    // The cap is policy-configurable.
    let mut policy = Policy::default();
    policy.max_password_len = 8;
    assert!(matches!(
        verify_with(PW, "$1$syntheti$66x8tRkyybeg1zZgzkDxv/", &policy),
        Err(Error::PasswordTooLong { max: 8, .. })
    ));
}

#[test]
fn pbkdf2_checksum_must_be_exact_digest_length() {
    // Truncated checksums must be malformed, never a 1-in-256 accept.
    for hash in [
        // Django sha256 (want 32 bytes): 1 byte, 31 bytes, 33 bytes.
        "pbkdf2_sha256$1000$syntheticsalt$AA==",
        "pbkdf2_sha256$1000$syntheticsalt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        "pbkdf2_sha256$1000$syntheticsalt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        // Django sha1 (want 20 bytes): 32-byte checksum.
        "pbkdf2_sha1$1000$syntheticsalt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        // passlib sha256 (want 32): 1 byte.
        "$pbkdf2-sha256$1000$c3ludGhldGljLXNhbHQtMQ$AA",
        // passlib sha512 (want 64): 32 bytes.
        "$pbkdf2-sha512$1000$c3ludGhldGljLXNhbHQtMQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        // passlib sha1 (want 20): 32 bytes.
        "$pbkdf2$1000$c3ludGhldGljLXNhbHQtMQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        assert!(
            matches!(verify(PW, hash), Err(Error::Malformed(_))),
            "{hash} -> {:?}",
            verify(PW, hash)
        );
    }
}

#[test]
fn pbkdf2_empty_salt_rejected() {
    for hash in [
        "pbkdf2_sha256$1000$$2ulcJOCZ5WdHtQf5K01aTZEJU9zP1SWjU9I5ZRZVoW8=",
        "$pbkdf2-sha256$1000$$mNJKV7vUGQ4SborpT4hpIOQX4yG3d731Pi9/ARYVTzI",
    ] {
        assert!(
            matches!(verify(PW, hash), Err(Error::Malformed(_))),
            "{hash}"
        );
        assert!(needs_update(hash), "{hash}");
    }
}

#[test]
fn needs_update_never_trusts_a_modern_prefix() {
    for hash in [
        // Garbage after a modern prefix.
        "$argon2id$garbage",
        "$argon2id$v=19$m=19456,t=2,p=1$onlysalt",
        "$scrypt$garbage",
        "$y$garbage",
        "$y$salt$checksum",
        "$7$salt$checksum",
        "$2b$12$abcdefghijklmnopqrstuu", // salt only, no checksum
        "$2b$12$short",
        "$2b$99$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW", // cost > 31
        "$2b$03$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW", // cost < 4
        // Weak parameters.
        "$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        "$argon2id$v=19$m=19456,t=1,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        "$argon2i$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        "$argon2id$v=16$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        "$argon2id$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG", // no v= is v16
        "$scrypt$ln=10,r=8,p=1$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$scrypt$ln=17,r=1,p=1$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        // PBKDF2: strong rounds but truncated checksum / empty salt.
        "pbkdf2_sha256$600000$salt$AA==",
        "pbkdf2_sha256$600000$$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "$pbkdf2-sha512$210000$c2FsdA$aGFzaA",
        // PHC-style PBKDF2 is not a supported format; flag it.
        "$pbkdf2-sha256$i=600000,l=32$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        // Django wrappers for modern schemes are not verified here.
        "bcrypt_sha256$$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
        "{PBKDF2}1000$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    ] {
        assert!(needs_update(hash), "should need update: {hash}");
    }
}

#[test]
fn needs_update_accepts_strong_well_formed_modern_hashes() {
    for hash in [
        "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        "$argon2id$v=19$m=47104,t=1,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        "$scrypt$ln=17,r=8,p=1$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$scrypt$ln=16,r=8,p=2$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
        "$2$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
        // yescrypt: structural validation only (params not decoded).
        "$y$j9T$abcdefghijklmnopqrstuv$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
        "{CRYPT}$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
    ] {
        assert!(!needs_update(hash), "should not need update: {hash}");
    }
    assert_eq!(
        identify("$2$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW")
            .unwrap()
            .scheme,
        Scheme::Bcrypt
    );
    // min_bcrypt_cost is policy-configurable.
    let mut policy = Policy::default();
    policy.min_bcrypt_cost = 14;
    assert!(needs_update_with(
        "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
        &policy
    ));
}

#[test]
fn ldap_salted_zero_salt_rejected() {
    // {SSHA} of exactly the 20-byte SHA-1 digest: no salt at all.
    assert!(matches!(
        verify(PW, "{SSHA}Edv+L6953p8anmFFgBWoDxFYY4Q="),
        Err(Error::Malformed(_))
    ));
    // The same bytes under the unsalted label verify.
    assert_eq!(verify(PW, "{SHA}Edv+L6953p8anmFFgBWoDxFYY4Q="), Ok(true));
}

#[test]
fn crypt_salt_alphabet_and_length_parity() {
    for hash in [
        "$1$synthetictoolong$66x8tRkyybeg1zZgzkDxv/", // salt > 8: no silent truncation
        "$1$synt!eti$66x8tRkyybeg1zZgzkDxv/",         // salt outside crypt alphabet
        "$1$syntheti$66x8tRkyybeg1zZgzkDxv!",         // checksum outside alphabet
        "$apr1$synthetictoolong$cRXaPRnzDNSlGDrqanZgv0",
        "$6$syntheticsalttoolong$Q8VHDIdaXy2OfGN/L5.iECMo56Fk322o42s3jKXD3b.Uxg.RlTVywM8vT7PgKh2vlOKoofCbLzZPItZEQ4tbP0",
        "$6$synthetic!salt$Q8VHDIdaXy2OfGN/L5.iECMo56Fk322o42s3jKXD3b.Uxg.RlTVywM8vT7PgKh2vlOKoofCbLzZPItZEQ4tbP0",
    ] {
        assert!(
            matches!(verify(PW, hash), Err(Error::Malformed(_))),
            "{hash} -> {:?}",
            verify(PW, hash)
        );
    }
}

#[test]
fn sha_crypt_rounds_below_1000_clamp_to_1000() {
    // Checksum is the glibc rounds=1000 output for this password/salt;
    // the SHA-crypt spec clamps a stored rounds=1 up to 1000.
    let h = "$6$rounds=1$syntheticsalt$BKmXlK2ELnY9wBENxfLY.xrcTu2D8/vg53tgvNQPSdjfZhViFdDQd8hbKF51tSqBO1v7UK7dSJVrhOYghsOYM.";
    assert_eq!(verify(PW, h), Ok(true));
    assert_eq!(identify(h).unwrap().rounds, Some(1));
}

#[test]
fn rounds_overflow_is_excessive_cost_not_malformed() {
    for hash in [
        "$6$rounds=99999999999999999999$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "pbkdf2_sha256$99999999999999999999$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "$pbkdf2-sha256$99999999999999999999$c2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        assert!(
            matches!(
                verify(PW, hash),
                Err(Error::ExcessiveCost {
                    rounds: u32::MAX,
                    ..
                })
            ),
            "{hash} -> {:?}",
            verify(PW, hash)
        );
        assert!(needs_update(hash), "{hash}");
    }
    // Non-digit rounds stay malformed; signed rounds are not accepted.
    for hash in [
        "$6$rounds=+1000$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "pbkdf2_sha256$+1000$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "pbkdf2_sha256$10x0$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    ] {
        assert!(
            matches!(verify(PW, hash), Err(Error::Malformed(_))),
            "{hash}"
        );
    }
}

#[test]
fn lowered_default_cost_caps() {
    let policy = Policy::default();
    assert_eq!(policy.max_pbkdf2_rounds, 2_000_000);
    assert_eq!(policy.max_sha_crypt_rounds, 500_000);
    assert_eq!(policy.max_phpass_log2, 17);
    assert_eq!(policy.max_password_len, 1024);
    assert!(matches!(
        verify(
            PW,
            "pbkdf2_sha256$2000001$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ),
        Err(Error::ExcessiveCost { .. })
    ));
    // phpass exponent 18 ('G' is itoa64 index 18) is over the cap.
    assert!(matches!(
        verify(PW, "$P$GsynthetiJgiq0vH3B7tzS4dBu8zv7/"),
        Err(Error::ExcessiveCost { rounds: 18, .. })
    ));
}

#[test]
fn base64_malleability_rejected() {
    // Same decoded bytes, non-canonical spelling: non-zero unused
    // trailing bits, or wrong padding. All must be malformed.
    for hash in [
        // Django checksum ends ...VoW8= ; W8 -> W9 sets a trailing bit.
        "pbkdf2_sha256$1000$syntheticsalt$2ulcJOCZ5WdHtQf5K01aTZEJU9zP1SWjU9I5ZRZVoW9=",
        // Excess padding.
        "pbkdf2_sha256$1000$syntheticsalt$2ulcJOCZ5WdHtQf5K01aTZEJU9zP1SWjU9I5ZRZVoW8==",
        // LDAP {SHA} checksum with a trailing-bit flip (Q= -> R=).
        "{SHA}Edv+L6953p8anmFFgBWoDxFYY4R=",
        // passlib ab64 checksum trailing-bit flip (zI -> zJ).
        "$pbkdf2-sha256$1000$c3ludGhldGljLXNhbHQtMQ$mNJKV7vUGQ4SborpT4hpIOQX4yG3d731Pi9/ARYVTzJ",
    ] {
        assert!(
            matches!(verify(PW, hash), Err(Error::Malformed(_))),
            "{hash} -> {:?}",
            verify(PW, hash)
        );
    }
    // Omitting canonical padding is still accepted (common in LDAP).
    assert_eq!(verify(PW, "{SHA}Edv+L6953p8anmFFgBWoDxFYY4Q"), Ok(true));
}

#[test]
fn verify_and_update_modern_hash_is_unsupported() {
    // Documented behaviour: modern hashes route to their own crates;
    // the rehash closure must not run.
    let err = verify_and_update(
        PW,
        "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        |_| -> Result<String, String> { panic!("rehash called for unsupported scheme") },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        legacy_password_verify::MigrateError::Verify(Error::Unsupported(Scheme::Argon2))
    ));
}

/// Deterministic xorshift for the fuzz-ish sweeps (no extra deps).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn fuzzish_random_garbage_never_panics_or_verifies() {
    const ALPHABET: &[u8] =
        b"$./=0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz{}-*_ \t\xc3\xa9";
    let mut rng = Rng(0x853c_49e6_748f_ea9b);
    for _ in 0..4000 {
        let len = (rng.next() % 140) as usize;
        let mut s = String::new();
        for _ in 0..len {
            s.push(ALPHABET[(rng.next() as usize) % ALPHABET.len()] as char);
        }
        let _ = identify(&s);
        let _ = needs_update(&s);
        assert_ne!(verify(PW, &s), Ok(true), "garbage verified: {s:?}");
    }
}

#[test]
fn fuzzish_mutations_of_real_hashes_never_verify() {
    let vectors = [
        "pbkdf2_sha256$1000$syntheticsalt$2ulcJOCZ5WdHtQf5K01aTZEJU9zP1SWjU9I5ZRZVoW8=",
        "$pbkdf2-sha256$1000$c3ludGhldGljLXNhbHQtMQ$mNJKV7vUGQ4SborpT4hpIOQX4yG3d731Pi9/ARYVTzI",
        "{SSHA}XhYTdYwtFbpV0DIuz76MTwq7hB5zeW50aGV0aWNzYWx0",
        "$P$BsynthetiJgiq0vH3B7tzS4dBu8zv7/",
        "$1$syntheti$66x8tRkyybeg1zZgzkDxv/",
        "$6$syntheticsalt$Q8VHDIdaXy2OfGN/L5.iECMo56Fk322o42s3jKXD3b.Uxg.RlTVywM8vT7PgKh2vlOKoofCbLzZPItZEQ4tbP0",
        "sha1$syntheticsalt$f41523ca632957d6c5e3acdbf447436f9b17a628",
    ];
    for hash in vectors {
        // Every truncation.
        for end in 0..hash.len() {
            let truncated = &hash[..end];
            if truncated == hash.trim_end_matches('=') {
                continue; // omitted base64 padding is an accepted spelling
            }
            assert_ne!(
                verify(PW, truncated),
                Ok(true),
                "truncation verified: {truncated:?}"
            );
            let _ = needs_update(truncated);
        }
        // Single-byte substitutions at sampled positions (bounded so
        // the debug-profile KDF work stays fast): every position for
        // short hashes, a deterministic sample for long ones.
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ hash.len() as u64);
        let positions: Vec<usize> = if hash.len() <= 48 {
            (0..hash.len()).collect()
        } else {
            let mut v: Vec<usize> = (0..16)
                .map(|_| (rng.next() as usize) % hash.len())
                .collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        for i in positions {
            let replacements: &[u8] = if hash.len() <= 48 { b"A0$./" } else { b"A$" };
            for &replacement in replacements {
                if hash.as_bytes()[i] == replacement {
                    continue;
                }
                let mut mutated = hash.as_bytes().to_vec();
                mutated[i] = replacement;
                let mutated = String::from_utf8(mutated).unwrap();
                if mutated.eq_ignore_ascii_case(hash) {
                    continue; // hex / LDAP-prefix case is an accepted spelling
                }
                assert_ne!(
                    verify(PW, &mutated),
                    Ok(true),
                    "mutation verified: {mutated:?} (from {hash:?})"
                );
                let _ = identify(&mutated);
                let _ = needs_update(&mutated);
            }
        }
    }
}

#[test]
fn empty_salt_crypt_hashes_verify() {
    // glibc crypt() output for PW with an empty salt; passlib also
    // allows 0-length md5crypt / sha-crypt salts.
    assert_eq!(verify(PW, "$1$$D2SqFonvg1QC5tMuY7V98/"), Ok(true));
    assert_eq!(
        verify(
            PW,
            "$6$rounds=1000$$hwDCYoQiWt8qJo1OCmNLK0nLOFORakvbVbLj8uKGlniGbOjGn/zossU1kyOkknh56Km5M39d2plcI.dTBn48u/"
        ),
        Ok(true)
    );
    assert_eq!(verify(b"wrong", "$1$$D2SqFonvg1QC5tMuY7V98/"), Ok(false));
}

#[test]
fn scrypt_7_form_decodes_r_and_p_and_real_salt_lengths() {
    // $7$ params: log2(N) 1 char, r and p 5 chars each, little-endian
    // in the crypt alphabet ('F'=17, '6'=8, '/'=1, '.'=0), then the
    // raw salt (22 chars as libxcrypt writes, 43 as libsodium does).
    let checksum = "A".repeat(42) + ".";
    for salt_len in [0usize, 22, 43, 64] {
        let strong = format!("$7$F6..../....{}$", "a".repeat(salt_len)) + &checksum;
        assert!(!needs_update(&strong), "strong $7$ flagged: {strong}");
    }
    // ln=16 with p=2 also meets the minimum.
    let strong = format!("$7$E6....0....{}$", "a".repeat(22)) + &checksum;
    assert!(!needs_update(&strong), "ln=16 p=2 flagged: {strong}");
    for weak in [
        // r=1: memory cost far below the OWASP minimum.
        format!("$7$F/..../....{}$", "a".repeat(22)) + &checksum,
        // r=0 / p=0 are not valid scrypt parameters.
        format!("$7$F...........{}$", "a".repeat(22)) + &checksum,
        // ln=14 (libxcrypt default) needs an update.
        format!("$7$C6..../....{}$", "a".repeat(22)) + &checksum,
        // Salt longer than the format allows.
        format!("$7$F6..../....{}$", "a".repeat(65)) + &checksum,
        // Non-canonical checksum: last char carries only 2 bits.
        format!("$7$F6..../....{}$", "a".repeat(22)) + &"A".repeat(42) + "z",
    ] {
        assert!(needs_update(&weak), "weak/invalid $7$ accepted: {weak}");
    }
}
