//! Known-answer vectors. Every hash below was generated for the
//! synthetic password `synthetic-test-password` with passlib 1.9.6 in
//! an isolated venv (deleted after generation), except the two
//! `{SHA256}`/`{SHA512}` LDAP forms and Django unsalted forms, which
//! were built directly with Python hashlib from their format specs.
//! No real credentials anywhere.

use legacy_password_verify::{identify, needs_update, verify, verify_and_update, Error, Scheme};

const PW: &[u8] = b"synthetic-test-password";
const WRONG: &[u8] = b"synthetic-wrong-password";

const VECTORS: &[(Scheme, &str)] = &[
    (Scheme::DjangoPbkdf2Sha256, "pbkdf2_sha256$1000$syntheticsalt$2ulcJOCZ5WdHtQf5K01aTZEJU9zP1SWjU9I5ZRZVoW8="),
    (Scheme::DjangoPbkdf2Sha1, "pbkdf2_sha1$1000$syntheticsalt$l6lroRiAlD3FAY97ORBphRiua6k="),
    (Scheme::DjangoSaltedSha1, "sha1$syntheticsalt$f41523ca632957d6c5e3acdbf447436f9b17a628"),
    (Scheme::DjangoSaltedMd5, "md5$syntheticsalt$4121ccc72bf2e2feb43bb4d6e72f35b3"),
    (Scheme::DjangoUnsaltedSha1, "sha1$$11dbfe2faf79de9f1a9e61458015a80f11586384"),
    (Scheme::DjangoUnsaltedMd5, "md5$$5f7fc35ca08b43ac352a5bea4b4b68f9"),
    (Scheme::Pbkdf2Sha256, "$pbkdf2-sha256$1000$c3ludGhldGljLXNhbHQtMQ$mNJKV7vUGQ4SborpT4hpIOQX4yG3d731Pi9/ARYVTzI"),
    (Scheme::Pbkdf2Sha1, "$pbkdf2$1000$c3ludGhldGljLXNhbHQtMQ$NBIttHq..890mmokH8hJs2OYp0s"),
    (Scheme::Pbkdf2Sha512, "$pbkdf2-sha512$1000$c3ludGhldGljLXNhbHQtMQ$OiZNU5dEVPc/ko9FIP0KUXBnUf4SlILPHekgWJTEhplyiGu/.0dteIiyO7/dTBfj58/O6sl7ZhYmfsgrtSG3fA"),
    (Scheme::LdapMd5, "{MD5}X3/DXKCLQ6w1KlvqS0to+Q=="),
    (Scheme::LdapSha1, "{SHA}Edv+L6953p8anmFFgBWoDxFYY4Q="),
    (Scheme::LdapSaltedMd5, "{SMD5}YUSomC8BGiJFOrdXQaPQInN5bnRoZXRpY3NhbHQ="),
    (Scheme::LdapSaltedSha1, "{SSHA}XhYTdYwtFbpV0DIuz76MTwq7hB5zeW50aGV0aWNzYWx0"),
    (Scheme::LdapSaltedSha256, "{SSHA256}jJnkbr1BGe3Xp4VeTKUTrajIiB9u4fU5DgGcofGkwuVzeW50aGV0aWNzYWx0"),
    (Scheme::LdapSaltedSha512, "{SSHA512}sLWdIlfiQ3CGm+5WafmjVWLmbtXGMsUR/bTWgonPZWv1T4uIIn1y37BlDQBfia+9n8E4jsplKdg7EkgFbkIx0HN5bnRoZXRpY3NhbHQ="),
    (Scheme::LdapSha256, "{SHA256}nsoNLbpYVuN0v/vSie0w2yodbBbctzIC6+V7kzXmewQ="),
    (Scheme::LdapSha512, "{SHA512}kaBzGDrMXLIs7tjUI9KKe+8jeF4SHfyLYzXxy+vummezm7a64VcnuDX7cdQn/NeYpBfRBqXufMVSINPddCIENg=="),
    (Scheme::Phpass, "$P$BsynthetiJgiq0vH3B7tzS4dBu8zv7/"),
    (Scheme::Md5Crypt, "$1$syntheti$66x8tRkyybeg1zZgzkDxv/"),
    (Scheme::Apr1Crypt, "$apr1$syntheti$cRXaPRnzDNSlGDrqanZgv0"),
    (Scheme::Sha256Crypt, "$5$syntheticsalt$at/6yi8ecZw2g1ly/k8jbhBC5dq4/1RdeLuoNgX70M/"),
    (Scheme::Sha256Crypt, "$5$rounds=10000$syntheticsalt$8akHi9mUjoFJI7cv4LNNgLubEdX.rjjJjReZxBl28k."),
    (Scheme::Sha512Crypt, "$6$syntheticsalt$Q8VHDIdaXy2OfGN/L5.iECMo56Fk322o42s3jKXD3b.Uxg.RlTVywM8vT7PgKh2vlOKoofCbLzZPItZEQ4tbP0"),
    (Scheme::HexMd5, "5f7fc35ca08b43ac352a5bea4b4b68f9"),
    (Scheme::HexSha1, "11dbfe2faf79de9f1a9e61458015a80f11586384"),
    (Scheme::HexSha256, "9eca0d2dba5856e374bffbd289ed30db2a1d6c16dcb73202ebe57b9335e67b04"),
    (Scheme::HexSha512, "91a073183acc5cb22ceed8d423d28a7bef23785e121dfc8b6335f1cbebee9a67b39bb6bae15727b835fb71d427fcd798a417d106a5ee7cc55220d3dd74220436"),
    (Scheme::Mysql41, "*072E43ECB61496A954DEFA6DA977806C207F7339"),
];

#[test]
fn all_vectors_verify_and_reject_wrong() {
    for (scheme, hash) in VECTORS {
        assert_eq!(identify(hash).map(|i| i.scheme), Some(*scheme), "{hash}");
        assert_eq!(verify(PW, hash), Ok(true), "{hash}");
        assert_eq!(verify(WRONG, hash), Ok(false), "{hash}");
        assert!(
            needs_update(hash),
            "legacy vector should need update: {hash}"
        );
    }
}

#[test]
fn empty_and_unicode_passwords() {
    let empty = "pbkdf2_sha256$1000$syntheticsalt$nxhFdjV5YKCtmQHAU1I8djIXR7eRWjzQuFQBkZ/7v8k=";
    assert_eq!(verify(b"", empty), Ok(true));
    assert_eq!(verify(PW, empty), Ok(false));
    let unicode = "pbkdf2_sha256$1000$syntheticsalt$BK1Bhr1iRn5MDI9eXTBmNUNiB1qxB8qpXLT9tkflfTw=";
    assert_eq!(verify("pässwörd-合成".as_bytes(), unicode), Ok(true));
}

#[test]
fn identify_rounds_and_modern_schemes() {
    assert_eq!(identify(VECTORS[0].1).unwrap().rounds, Some(1000));
    assert_eq!(
        identify("$5$rounds=10000$salt$checksum").unwrap().rounds,
        Some(10000)
    );
    assert_eq!(identify("$6$salt$checksum").unwrap().rounds, Some(5000));
    assert_eq!(
        identify("$P$BsynthetiJgiq0vH3B7tzS4dBu8zv7/")
            .unwrap()
            .rounds,
        Some(13)
    );
    assert_eq!(
        identify("$2b$12$abcdefghijklmnopqrstuu").unwrap().scheme,
        Scheme::Bcrypt
    );
    assert_eq!(
        identify("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA")
            .unwrap()
            .scheme,
        Scheme::Argon2
    );
    assert_eq!(identify("$7$salt$checksum").unwrap().scheme, Scheme::Scrypt);
    assert_eq!(
        identify("$y$salt$checksum").unwrap().scheme,
        Scheme::Yescrypt
    );
    assert_eq!(
        identify("$sha1$40000$salt$checksum").unwrap().scheme,
        Scheme::Sha1Crypt
    );
    assert_eq!(identify("{CRYPT}$6$syntheticsalt$Q8VHDIdaXy2OfGN/L5.iECMo56Fk322o42s3jKXD3b.Uxg.RlTVywM8vT7PgKh2vlOKoofCbLzZPItZEQ4tbP0").unwrap().scheme, Scheme::Sha512Crypt);
    assert_eq!(identify("not a hash"), None);
    assert_eq!(identify(""), None);
}

#[test]
fn crypt_wrapped_ldap_verifies() {
    let h = "{CRYPT}$1$syntheti$66x8tRkyybeg1zZgzkDxv/";
    assert_eq!(verify(PW, h), Ok(true));
}

#[test]
fn needs_update_policy() {
    // Strong, well-formed modern hashes do not need an update. The
    // bcrypt/argon2 strings are shape-valid examples, not credentials.
    assert!(!needs_update(
        "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
    ));
    assert!(!needs_update(
        "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
    ));
    assert!(needs_update(
        "$2b$10$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
    ));
    assert!(!needs_update(
        "pbkdf2_sha256$600000$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    ));
    assert!(needs_update(
        "pbkdf2_sha256$599999$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    ));
    assert!(!needs_update(
        "$pbkdf2-sha512$210000$c3ludGhldGljLXNhbHQtMQ$OiZNU5dEVPc/ko9FIP0KUXBnUf4SlILPHekgWJTEhplyiGu/.0dteIiyO7/dTBfj58/O6sl7ZhYmfsgrtSG3fA"
    ));
    assert!(needs_update("garbage"));
}

#[test]
fn unsupported_and_unknown_are_errors_not_false() {
    assert_eq!(
        verify(PW, "$2b$12$abcdefghijklmnopqrstuu"),
        Err(Error::Unsupported(Scheme::Bcrypt))
    );
    assert_eq!(verify(PW, "garbage"), Err(Error::UnknownScheme));
    assert!(matches!(
        verify(PW, "pbkdf2_sha256$abc$salt$AAAA"),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(
        verify(PW, "{SSHA}!!!not-base64!!!"),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(verify(PW, "$P$Bshort"), Err(Error::Malformed(_))));
}

#[test]
fn excessive_cost_is_refused_before_work() {
    let h = "pbkdf2_sha256$99999999$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    assert!(matches!(
        verify(PW, h),
        Err(Error::ExcessiveCost {
            rounds: 99_999_999,
            ..
        })
    ));
    let h = "$6$rounds=99999999$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert!(matches!(verify(PW, h), Err(Error::ExcessiveCost { .. })));
    // phpass exponent 30 ('z' is itoa64 index 63; 'S' is 30)
    let h = "$P$SsynthetiJgiq0vH3B7tzS4dBu8zv7/";
    assert!(matches!(
        verify(PW, h),
        Err(Error::ExcessiveCost { rounds: 30, .. })
    ));
}

#[test]
fn tampered_checksum_fails() {
    let good = VECTORS[0].1;
    let mut bad = good.to_string();
    bad.replace_range(30..31, "A");
    if bad == good {
        bad.replace_range(30..31, "B");
    }
    assert_eq!(verify(PW, &bad), Ok(false));
}

#[test]
fn verify_and_update_flow() {
    let hash = VECTORS[17].1; // phpass
    let out = verify_and_update(PW, hash, |_| Ok::<_, String>("$argon2id$new".into())).unwrap();
    assert!(out.valid && out.needs_update);
    assert_eq!(out.new_hash.as_deref(), Some("$argon2id$new"));
    assert_eq!(out.scheme, Scheme::Phpass);

    // Wrong password: rehash closure must not run.
    let out = verify_and_update(WRONG, hash, |_| -> Result<String, String> {
        panic!("rehash called on wrong password")
    })
    .unwrap();
    assert!(!out.valid);
    assert_eq!(out.new_hash, None);

    // Rehash error propagates.
    let err = verify_and_update(PW, hash, |_| Err::<String, _>("boom")).unwrap_err();
    assert!(matches!(
        err,
        legacy_password_verify::MigrateError::Rehash("boom")
    ));
}

#[test]
fn malformed_inputs_never_panic() {
    for h in [
        "$5",
        "$6",
        "$5é$salt$checksum",
        "$P$ééééééééééééééé",
        "$1$",
        "$apr1$$",
        "{SSHA}",
        "{CRYPT}",
        "{CRYPT}{CRYPT}$1$syntheti$66x8tRkyybeg1zZgzkDxv/",
        "pbkdf2_sha256$1000$salt",
        "sha1$salt",
        "$pbkdf2-sha256$1000$onlysalt",
        "$6$rounds=abc$salt$checksum",
        "$6$rounds=99999999999999$salt$checksum",
        "pbkdf2_sha256$0$salt$AAAA",
        "$5$rounds=0$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        let _ = verify(PW, h); // must return, Ok or Err, never panic
        let _ = identify(h);
        let _ = needs_update(h);
    }
    assert_eq!(
        verify(PW, "{CRYPT}{CRYPT}$1$syntheti$66x8tRkyybeg1zZgzkDxv/"),
        Ok(true)
    );
}
