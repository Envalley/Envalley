use anyhow::{Result, anyhow};
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::{Error as PasswordError, SaltString},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use unicode_normalization::UnicodeNormalization;

pub fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

pub fn timestamp(seconds: i64) -> Result<String> {
    Ok(OffsetDateTime::from_unix_timestamp(seconds)?.format(&Rfc3339)?)
}

pub fn valid_timestamp(seconds: i64) -> bool {
    OffsetDateTime::from_unix_timestamp(seconds).is_ok_and(|dt| (0..=9999).contains(&dt.year()))
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    // No installation or decision can proceed without system randomness.
    getrandom::fill(&mut bytes).expect("System random source unavailable");
    bytes
}

pub fn id() -> String {
    format!("{:032x}", u128::from_be_bytes(random()))
}

pub fn valid_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn secret() -> String {
    URL_SAFE_NO_PAD.encode(random::<32>())
}

pub type Hash = [u8; 32];

#[derive(Clone, Copy)]
pub enum Purpose {
    Session,
    Personal,
    Automation,
    Invitation,
}

impl Purpose {
    pub fn digest(self, secret: &str) -> Option<Hash> {
        if secret.len() != 43 {
            return None;
        }
        let mut bytes = [0u8; 32];
        URL_SAFE_NO_PAD.decode_slice(secret, &mut bytes).ok()?;
        let domain = match self {
            Self::Session => "session",
            Self::Personal => "personal",
            Self::Automation => "automation",
            Self::Invitation => "invitation",
        };
        Some(
            Sha256::new()
                .chain_update(domain)
                .chain_update(bytes)
                .finalize()
                .into(),
        )
    }

    pub fn issue(self) -> (String, Hash) {
        let value = secret();
        let hash = self.digest(&value).expect("Generated a 32-byte token");
        (value, hash)
    }
}

pub fn login(raw: &str) -> Option<String> {
    let mut bytes = raw.bytes();
    (raw.len() <= 64
        && bytes.next()?.is_ascii_alphanumeric()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    .then(|| raw.to_ascii_lowercase())
}

pub fn password_input(raw: &str) -> Option<String> {
    const MAX: usize = 256;
    let value: String = raw.nfc().take(MAX + 1).collect();
    ((15..=MAX).contains(&value.chars().count()) && !value.contains(['\r', '\n', '\0']))
        .then_some(value)
}

pub fn password(login: &str, raw: &str) -> Option<String> {
    let value = password_input(raw)?;
    let first = value.chars().next()?;
    (!value.eq_ignore_ascii_case(login) && value.chars().any(|c| c != first)).then_some(value)
}

fn argon() -> Argon2<'static> {
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(19456, 2, 1, Some(32)).unwrap(),
    )
}

pub fn hash(normalized: &str) -> Result<String> {
    let salt = SaltString::encode_b64(&random::<16>()).expect("16-byte salt");
    argon()
        .hash_password(normalized.as_bytes(), &salt)
        .map(|phc| phc.to_string())
        .map_err(|_| anyhow!("Cannot compute password hash"))
}

// PasswordVerifier would otherwise take its work factor from the stored record.
fn record(phc: &str) -> Option<PasswordHash<'_>> {
    let record = PasswordHash::new(phc).ok()?;
    (record.algorithm.as_str() == "argon2id"
        && record.version == Some(19)
        && record.params.as_str() == "m=19456,t=2,p=1"
        && record.salt?.decode_b64(&mut [0; 16]).ok()?.len() == 16
        && record.hash?.len() == 32)
        .then_some(record)
}

pub fn valid_hash(phc: &str) -> bool {
    record(phc).is_some()
}

pub fn verify(normalized: &str, phc: &str) -> Result<bool> {
    let record = record(phc).ok_or_else(|| anyhow!("Invalid password record"))?;
    match argon().verify_password(normalized.as_bytes(), &record) {
        Ok(()) => Ok(true),
        Err(PasswordError::Password) => Ok(false),
        Err(_) => Err(anyhow!("Cannot verify password")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_password_and_account_boundaries() {
        assert_eq!(login("A-1._").as_deref(), Some("a-1._"));
        assert!(login(&"A".repeat(64)).is_some());
        for raw in [
            "",
            ".a",
            "_a",
            "-a",
            "а",
            "x@x",
            "a ",
            "a\n",
            &"a".repeat(65),
        ] {
            assert!(login(raw).is_none());
        }
        let admin = "administrator123";
        for raw in [
            "a",
            "12345678901234",
            admin,
            "ADMINISTRATOR123",
            &"a".repeat(15),
            &"🙂".repeat(256),
            &"ab".repeat(129),
            "123456789012345\n",
            "123456789012345\r",
            "123456789012345\0",
        ] {
            assert!(password(admin, raw).is_none());
        }
        assert!(password(admin, &"🙂a".repeat(128)).is_some());
        assert!(password_input(&"e\u{301}".repeat(256)).is_some());
        assert!(
            password(admin, " 123456789012e\u{301} ").as_deref() == Some(" 123456789012é "),
            "password NFC normalization should preserve spaces",
        );
        assert!(
            password(admin, "1234567890123e\u{301}").is_none(),
            "password shorter than 15 NFC scalar values must be rejected",
        );
    }

    #[test]
    fn one_phc_format_and_a_fresh_salt() {
        let value = secret();
        let first = hash(&value).unwrap();
        assert!(valid_hash(&first));
        assert!(first != hash(&value).unwrap());
        assert!(verify(&value, &first).unwrap());
        assert!(!verify(&secret(), &first).unwrap());
        assert!(verify(&value, "invalid").is_err());
        for other in ["argon2i", "v=16", "m=64", "t=1", "p=2"] {
            let from = if other == "argon2i" {
                "argon2id"
            } else if other.starts_with("m=") {
                "m=19456"
            } else if other.starts_with("v=") {
                "v=19"
            } else if other.starts_with("t=") {
                "t=2"
            } else {
                "p=1"
            };
            let invalid = first.replace(from, other);
            assert!(!valid_hash(&invalid));
            assert!(verify(&value, &invalid).is_err());
        }
    }

    #[test]
    fn token_values_are_canonical_and_separated_by_purpose() {
        let value = secret();
        let hashes: std::collections::HashSet<_> = [
            Purpose::Session,
            Purpose::Automation,
            Purpose::Invitation,
            Purpose::Personal,
        ]
        .map(|p| p.digest(&value).unwrap())
        .into_iter()
        .collect();
        assert_eq!(hashes.len(), 4);
        for malformed in [
            "",
            &value[..42],
            &format!("{value}="),
            &format!("{}!", &value[..42]),
        ] {
            assert!(Purpose::Personal.digest(malformed).is_none());
        }
    }
}
