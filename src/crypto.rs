use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement, TransactionTrait};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::Sha256;
use time::OffsetDateTime;

#[derive(Clone)]
pub struct KeyMaterial {
    pub kid: String,
    signing_key: SigningKey,
    verification_keys: HashMap<String, VerifyingKey>,
    hmac_key: [u8; 32],
}

impl KeyMaterial {
    pub async fn load_or_create(db: &DatabaseConnection) -> Result<Self> {
        let hmac_key = load_or_create_hmac_key(db).await?;
        let active = db
            .query_one(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT kid FROM signing_keys WHERE status = 'active' LIMIT 1".to_owned(),
            ))
            .await?;
        if active.is_none() {
            insert_initial_signing_key(db).await?;
        }

        let rows = db
            .query_all(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT kid, private_key, status FROM signing_keys WHERE status IN ('active', 'retiring') ORDER BY activated_at DESC".to_owned(),
            ))
            .await?;
        let mut active_key = None;
        let mut verification_keys = HashMap::new();
        for row in rows {
            let kid: String = row.try_get("", "kid")?;
            let bytes: Vec<u8> = row.try_get("", "private_key")?;
            let status: String = row.try_get("", "status")?;
            let secret: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("数据库中的 Ed25519 私钥长度无效"))?;
            let signing_key = SigningKey::from_bytes(&secret);
            verification_keys.insert(kid.clone(), signing_key.verifying_key());
            if status == "active" && active_key.is_none() {
                active_key = Some((kid, signing_key));
            }
        }
        let (kid, signing_key) =
            active_key.ok_or_else(|| anyhow::anyhow!("缺少 active 签名密钥"))?;
        Ok(Self {
            kid,
            signing_key,
            verification_keys,
            hmac_key,
        })
    }

    pub fn public_jwks(&self) -> Vec<Value> {
        self.verification_keys
            .iter()
            .map(|(kid, key)| public_jwk(kid, key))
            .collect()
    }

    pub fn sign_jwt<T: Serialize>(&self, claims: &T) -> Result<String> {
        let header = json!({"alg": "EdDSA", "kid": self.kid, "typ": "JWT"});
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
        let signing_input = format!("{header}.{payload}");
        let signature = self.signing_key.sign(signing_input.as_bytes());
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ))
    }

    pub fn verify_jwt(&self, token: &str) -> Result<Value> {
        let mut parts = token.split('.');
        let header = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("JWT 格式无效"))?;
        let payload = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("JWT 格式无效"))?;
        let signature = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("JWT 格式无效"))?;
        if parts.next().is_some() {
            bail!("JWT 格式无效");
        }
        let parsed_header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header)?)?;
        let kid = parsed_header
            .get("kid")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("JWT 缺少 kid"))?;
        if parsed_header.get("alg") != Some(&Value::String("EdDSA".into()))
            || parsed_header.get("typ") != Some(&Value::String("JWT".into()))
            || parsed_header.get("crit").is_some()
        {
            bail!("JWT 算法或 header 不受信任");
        }
        let verification_key = self
            .verification_keys
            .get(kid)
            .ok_or_else(|| anyhow::anyhow!("JWT kid 不受信任"))?;
        let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature)?)?;
        verification_key.verify(format!("{header}.{payload}").as_bytes(), &signature)?;
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?;
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let exp = claims
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow::anyhow!("JWT 缺少 exp"))?;
        if exp <= now {
            bail!("JWT 已过期");
        }
        Ok(claims)
    }

    pub fn hmac(&self, purpose: &str, value: &[u8]) -> [u8; 32] {
        let mut derivation =
            Hmac::<Sha256>::new_from_slice(&self.hmac_key).expect("HMAC 接受任意长度密钥");
        derivation.update(b"obop:v1:");
        derivation.update(purpose.as_bytes());
        let derived = derivation.finalize().into_bytes();
        let mut mac = Hmac::<Sha256>::new_from_slice(&derived).expect("HMAC 接受任意长度密钥");
        mac.update(value);
        mac.finalize().into_bytes().into()
    }
}

pub async fn rotate_signing_key(
    db: &DatabaseConnection,
    retire_after_seconds: u64,
) -> Result<String> {
    let signing_key = SigningKey::generate(&mut OsRng);
    let kid = random_urlsafe(12);
    let jwk = public_jwk(&kid, &signing_key.verifying_key());
    let txn = db.begin().await?;
    let modifier = format!("+{retire_after_seconds} seconds");
    let changed = txn
        .execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            r#"UPDATE signing_keys
               SET status = 'retiring', retire_after = datetime(CURRENT_TIMESTAMP, ?)
               WHERE status = 'active'"#,
            [modifier.into()],
        ))
        .await?;
    if changed.rows_affected() != 1 {
        txn.rollback().await?;
        bail!("签名密钥状态无效：预期恰好一个 active key");
    }
    txn.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO signing_keys(kid, algorithm, public_jwk, private_key, status) VALUES (?, 'EdDSA', ?, ?, 'active')",
        [kid.clone().into(), serde_json::to_string(&jwk)?.into(), signing_key.to_bytes().to_vec().into()],
    ))
    .await?;
    txn.commit().await?;
    Ok(kid)
}

pub async fn retire_eligible_signing_keys(db: &DatabaseConnection) -> Result<u64> {
    let changed = db
        .execute(Statement::from_string(
            DatabaseBackend::Sqlite,
            r#"UPDATE signing_keys
               SET status = 'retired', retired_at = CURRENT_TIMESTAMP
               WHERE status = 'retiring' AND retire_after IS NOT NULL
                 AND datetime(retire_after) <= CURRENT_TIMESTAMP"#
                .to_owned(),
        ))
        .await?;
    Ok(changed.rows_affected())
}

async fn insert_initial_signing_key(db: &DatabaseConnection) -> Result<()> {
    let signing_key = SigningKey::generate(&mut OsRng);
    let kid = random_urlsafe(12);
    let jwk = public_jwk(&kid, &signing_key.verifying_key());
    db.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO signing_keys(kid, algorithm, public_jwk, private_key, status) VALUES (?, 'EdDSA', ?, ?, 'active')",
        [kid.into(), serde_json::to_string(&jwk)?.into(), signing_key.to_bytes().to_vec().into()],
    )).await.context("无法保存初始签名密钥")?;
    Ok(())
}

async fn load_or_create_hmac_key(db: &DatabaseConnection) -> Result<[u8; 32]> {
    let mut candidate = [0_u8; 32];
    OsRng.fill_bytes(&mut candidate);
    db.execute(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT OR IGNORE INTO application_secrets(name, value) VALUES ('hmac-v1', ?)",
        [candidate.to_vec().into()],
    ))
    .await?;
    let row = db
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT value FROM application_secrets WHERE name = 'hmac-v1'".to_owned(),
        ))
        .await?
        .ok_or_else(|| anyhow::anyhow!("无法加载应用 HMAC 密钥"))?;
    let value: Vec<u8> = row.try_get("", "value")?;
    value
        .try_into()
        .map_err(|_| anyhow::anyhow!("数据库中的 HMAC 密钥长度无效"))
}

fn public_jwk(kid: &str, key: &VerifyingKey) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": URL_SAFE_NO_PAD.encode(key.as_bytes()),
        "use": "sig",
        "alg": "EdDSA",
        "kid": kid,
    })
}

pub fn random_urlsafe(bytes: usize) -> String {
    let mut value = vec![0_u8; bytes];
    OsRng.fill_bytes(&mut value);
    URL_SAFE_NO_PAD.encode(value)
}

pub fn verification_code() -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut bytes = [0_u8; 10];
    OsRng.fill_bytes(&mut bytes);
    let mut accumulator = 0_u32;
    let mut bits = 0_u8;
    let mut output = String::with_capacity(19);
    for byte in bytes {
        accumulator = (accumulator << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(ALPHABET[((accumulator >> bits) & 31) as usize] as char);
            if output.chars().filter(|c| *c != '-').count() % 4 == 0 && output.len() < 19 {
                output.push('-');
            }
        }
    }
    output
}

pub fn parse_verification_message(message: &str) -> Option<String> {
    let normalized = message.trim().to_ascii_uppercase();
    let code = normalized.strip_prefix("OBOP ")?;
    let compact: String = code.chars().filter(|c| *c != '-').collect();
    if compact.len() != 16
        || !compact
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
    {
        return None;
    }
    Some(
        compact
            .as_bytes()
            .chunks(4)
            .map(|chunk| std::str::from_utf8(chunk).expect("ASCII"))
            .collect::<Vec<_>>()
            .join("-"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_grouped_and_parseable() {
        let code = verification_code();
        assert_eq!(code.len(), 19);
        assert_eq!(
            parse_verification_message(&format!("obop {}", code.to_lowercase())),
            Some(code)
        );
        assert_eq!(parse_verification_message("the code is 1234"), None);
    }

    #[tokio::test]
    async fn retiring_key_stays_in_jwks_until_safety_window_passes() {
        let directory = tempfile::tempdir().unwrap();
        let db = crate::db::connect_and_migrate(&directory.path().join("keys.db"), 1_000)
            .await
            .unwrap();
        let initial = KeyMaterial::load_or_create(&db).await.unwrap();
        assert_eq!(initial.public_jwks().len(), 1);

        rotate_signing_key(&db, 3_600).await.unwrap();
        let rotated = KeyMaterial::load_or_create(&db).await.unwrap();
        assert_eq!(rotated.public_jwks().len(), 2);
        assert_eq!(retire_eligible_signing_keys(&db).await.unwrap(), 0);

        db.execute(Statement::from_string(
            DatabaseBackend::Sqlite,
            "UPDATE signing_keys SET retire_after = datetime(CURRENT_TIMESTAMP, '-1 second') WHERE status = 'retiring'".to_owned(),
        ))
        .await
        .unwrap();
        assert_eq!(retire_eligible_signing_keys(&db).await.unwrap(), 1);
        let retired = KeyMaterial::load_or_create(&db).await.unwrap();
        assert_eq!(retired.public_jwks().len(), 1);
    }

    #[tokio::test]
    async fn jwt_verification_rejects_expired_or_missing_exp() {
        let directory = tempfile::tempdir().unwrap();
        let db = crate::db::connect_and_migrate(&directory.path().join("jwt.db"), 1_000)
            .await
            .unwrap();
        let keys = KeyMaterial::load_or_create(&db).await.unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let expired = keys.sign_jwt(&json!({"exp": now - 1})).unwrap();
        let missing = keys.sign_jwt(&json!({"sub": "subject"})).unwrap();
        assert!(keys.verify_jwt(&expired).is_err());
        assert!(keys.verify_jwt(&missing).is_err());
    }
}
