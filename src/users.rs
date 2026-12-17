//! Bark Key 账户体系：注册、口令验证，以及忘记口令时的一次性验证码。
//!
//! 账户数据保存在密码隔离的 SQLite 数据库中；口令使用 Argon2 哈希，验证码只保存
//! 带盐哈希与有效期，不保存明文。

use anyhow::{Context, Result};
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MIN_PASSWORD_CHARS: usize = 6;
const MAX_PASSWORD_CHARS: usize = 128;
const MAX_LOGIN_ATTEMPTS: i64 = 5;
const LOGIN_LOCK_MS: i64 = 10 * 60 * 1_000;
const RESET_CODE_TTL_MS: i64 = 10 * 60 * 1_000;
const RESET_CODE_COOLDOWN_MS: i64 = 60 * 1_000;
const MAX_RESET_ATTEMPTS: i64 = 5;
const LEGACY_SEED_KEY: &str = "legacy_default_password_seeded";

#[derive(Clone)]
pub(crate) struct UserStore {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterOutcome {
    Registered,
    AlreadyExists,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginOutcome {
    Succeeded,
    InvalidCredentials,
    Locked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResetRequestOutcome {
    /// 验证码已写入，调用方需要把它推送到 Bark。
    CodeCreated,
    NotFound,
    Throttled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResetOutcome {
    Reset,
    Invalid,
    Expired,
    TooManyAttempts,
}

pub(crate) fn validate_password(password: &str) -> std::result::Result<(), &'static str> {
    let count = password.chars().count();
    if count < MIN_PASSWORD_CHARS {
        return Err("口令至少需要 6 个字符");
    }
    if count > MAX_PASSWORD_CHARS {
        return Err("口令不能超过 128 个字符");
    }
    if password.trim().is_empty() {
        return Err("口令不能全部为空白字符");
    }
    Ok(())
}

pub(crate) fn generate_verification_code() -> Result<String> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).context("failed to generate a verification code")?;
    let value = u32::from_le_bytes(bytes) % 1_000_000;
    Ok(format!("{value:06}"))
}

impl UserStore {
    pub(crate) fn open(path: &str) -> Result<Self> {
        if let Some(parent) = std::path::Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let connection = Connection::open(path)
            .with_context(|| format!("failed to open user database {path}"))?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .context("failed to configure user database busy timeout")?;
        connection
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 CREATE TABLE IF NOT EXISTS users (
                     bark_key TEXT PRIMARY KEY NOT NULL,
                     password_hash TEXT NOT NULL,
                     failed_attempts INTEGER NOT NULL DEFAULT 0,
                     locked_until_ms INTEGER NOT NULL DEFAULT 0,
                     created_at_ms INTEGER NOT NULL,
                     updated_at_ms INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS password_resets (
                     bark_key TEXT PRIMARY KEY NOT NULL,
                     code_hash TEXT NOT NULL,
                     salt TEXT NOT NULL,
                     expires_at_ms INTEGER NOT NULL,
                     attempts INTEGER NOT NULL DEFAULT 0,
                     sent_at_ms INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS meta (
                     key TEXT PRIMARY KEY NOT NULL,
                     value TEXT NOT NULL
                 );",
            )
            .context("failed to initialize the user database schema")?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|error| anyhow::anyhow!("user database lock poisoned: {error}"))
    }

    /// 给升级前已经保存的订阅补一个默认口令 `bark`，只执行一次。
    pub(crate) fn seed_legacy_default_passwords(
        &self,
        bark_keys: &[String],
        now_ms: i64,
    ) -> Result<usize> {
        let mut connection = self.lock()?;
        let seeded: Option<String> = connection
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![LEGACY_SEED_KEY],
                |row| row.get(0),
            )
            .optional()?;
        if seeded.is_some() {
            return Ok(0);
        }
        let default_hash = hash_password("bark")?;
        let transaction = connection.transaction()?;
        let mut inserted = 0usize;
        {
            let mut statement = transaction.prepare(
                "INSERT OR IGNORE INTO users
                     (bark_key, password_hash, failed_attempts, locked_until_ms, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, 0, 0, ?3, ?3)",
            )?;
            for key in bark_keys {
                inserted += statement.execute(params![key, default_hash, now_ms])?;
            }
        }
        transaction.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![LEGACY_SEED_KEY, "1"],
        )?;
        transaction.commit()?;
        Ok(inserted)
    }

    pub(crate) fn register(
        &self,
        bark_key: &str,
        password: &str,
        now_ms: i64,
    ) -> Result<RegisterOutcome> {
        let password_hash = hash_password(password)?;
        let connection = self.lock()?;
        let changed = connection.execute(
            "INSERT OR IGNORE INTO users
                 (bark_key, password_hash, failed_attempts, locked_until_ms, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, 0, 0, ?3, ?3)",
            params![bark_key, password_hash, now_ms],
        )?;
        Ok(if changed == 0 {
            RegisterOutcome::AlreadyExists
        } else {
            RegisterOutcome::Registered
        })
    }

    pub(crate) fn login(
        &self,
        bark_key: &str,
        password: &str,
        now_ms: i64,
    ) -> Result<LoginOutcome> {
        let connection = self.lock()?;
        let row = connection
            .query_row(
                "SELECT password_hash, failed_attempts, locked_until_ms FROM users WHERE bark_key = ?1",
                params![bark_key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((password_hash, failed_attempts, locked_until_ms)) = row else {
            return Ok(LoginOutcome::InvalidCredentials);
        };
        if locked_until_ms > now_ms {
            return Ok(LoginOutcome::Locked);
        }
        if verify_password(password, &password_hash) {
            connection.execute(
                "UPDATE users SET failed_attempts = 0, locked_until_ms = 0, updated_at_ms = ?2 WHERE bark_key = ?1",
                params![bark_key, now_ms],
            )?;
            Ok(LoginOutcome::Succeeded)
        } else {
            let attempts = failed_attempts.saturating_add(1);
            if attempts >= MAX_LOGIN_ATTEMPTS {
                connection.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until_ms = ?2 WHERE bark_key = ?1",
                    params![bark_key, now_ms.saturating_add(LOGIN_LOCK_MS)],
                )?;
            } else {
                connection.execute(
                    "UPDATE users SET failed_attempts = ?2 WHERE bark_key = ?1",
                    params![bark_key, attempts],
                )?;
            }
            Ok(LoginOutcome::InvalidCredentials)
        }
    }

    pub(crate) fn request_reset_code(
        &self,
        bark_key: &str,
        code: &str,
        now_ms: i64,
    ) -> Result<ResetRequestOutcome> {
        let connection = self.lock()?;
        let exists: Option<i64> = connection
            .query_row(
                "SELECT 1 FROM users WHERE bark_key = ?1",
                params![bark_key],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Ok(ResetRequestOutcome::NotFound);
        }
        let last_sent: Option<i64> = connection
            .query_row(
                "SELECT sent_at_ms FROM password_resets WHERE bark_key = ?1",
                params![bark_key],
                |row| row.get(0),
            )
            .optional()?;
        if last_sent.is_some_and(|sent| now_ms.saturating_sub(sent) < RESET_CODE_COOLDOWN_MS) {
            return Ok(ResetRequestOutcome::Throttled);
        }
        let mut salt_bytes = [0u8; 16];
        getrandom::fill(&mut salt_bytes).context("failed to generate a reset code salt")?;
        let salt = URL_SAFE_NO_PAD.encode(salt_bytes);
        let code_hash = hash_reset_code(&salt, bark_key, code);
        connection.execute(
            "INSERT INTO password_resets
                 (bark_key, code_hash, salt, expires_at_ms, attempts, sent_at_ms)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)
             ON CONFLICT(bark_key) DO UPDATE SET
                 code_hash = excluded.code_hash,
                 salt = excluded.salt,
                 expires_at_ms = excluded.expires_at_ms,
                 attempts = 0,
                 sent_at_ms = excluded.sent_at_ms",
            params![
                bark_key,
                code_hash,
                salt,
                now_ms.saturating_add(RESET_CODE_TTL_MS),
                now_ms
            ],
        )?;
        Ok(ResetRequestOutcome::CodeCreated)
    }

    pub(crate) fn cancel_reset_code(&self, bark_key: &str) -> Result<()> {
        let connection = self.lock()?;
        connection.execute(
            "DELETE FROM password_resets WHERE bark_key = ?1",
            params![bark_key],
        )?;
        Ok(())
    }

    pub(crate) fn reset_password(
        &self,
        bark_key: &str,
        code: &str,
        new_password: &str,
        now_ms: i64,
    ) -> Result<ResetOutcome> {
        let mut connection = self.lock()?;
        let row = connection
            .query_row(
                "SELECT code_hash, salt, expires_at_ms, attempts FROM password_resets WHERE bark_key = ?1",
                params![bark_key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((code_hash, salt, expires_at_ms, attempts)) = row else {
            return Ok(ResetOutcome::Invalid);
        };
        if now_ms > expires_at_ms {
            connection.execute(
                "DELETE FROM password_resets WHERE bark_key = ?1",
                params![bark_key],
            )?;
            return Ok(ResetOutcome::Expired);
        }
        if attempts >= MAX_RESET_ATTEMPTS {
            connection.execute(
                "DELETE FROM password_resets WHERE bark_key = ?1",
                params![bark_key],
            )?;
            return Ok(ResetOutcome::TooManyAttempts);
        }
        let candidate = hash_reset_code(&salt, bark_key, code);
        if !constant_time_eq(candidate.as_bytes(), code_hash.as_bytes()) {
            connection.execute(
                "UPDATE password_resets SET attempts = attempts + 1 WHERE bark_key = ?1",
                params![bark_key],
            )?;
            return Ok(ResetOutcome::Invalid);
        }
        let password_hash = hash_password(new_password)?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "UPDATE users SET password_hash = ?2, failed_attempts = 0, locked_until_ms = 0, updated_at_ms = ?3 WHERE bark_key = ?1",
            params![bark_key, password_hash, now_ms],
        )?;
        transaction.execute(
            "DELETE FROM password_resets WHERE bark_key = ?1",
            params![bark_key],
        )?;
        transaction.commit()?;
        Ok(ResetOutcome::Reset)
    }
}

fn hash_password(password: &str) -> Result<String> {
    let mut salt_bytes = [0u8; 16];
    getrandom::fill(&mut salt_bytes).context("failed to generate a password salt")?;
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|error| anyhow::anyhow!("failed to encode the password salt: {error}"))?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|error| anyhow::anyhow!("failed to hash the password: {error}"))?;
    Ok(hash.to_string())
}

fn verify_password(password: &str, encoded: &str) -> bool {
    match PasswordHash::new(encoded) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

fn hash_reset_code(salt: &str, bark_key: &str, code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"disaster-alert:password-reset-code:v1\0");
    hasher.update(salt.as_bytes());
    hasher.update(b"\0");
    hasher.update(bark_key.as_bytes());
    hasher.update(b"\0");
    hasher.update(code.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::ensure;

    fn store() -> Result<(tempfile::TempDir, UserStore)> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("users.sqlite3");
        let store = UserStore::open(&path.to_string_lossy())?;
        Ok((directory, store))
    }

    #[test]
    fn register_login_and_wrong_password() -> Result<()> {
        let (_directory, store) = store()?;
        ensure!(store.register("userkey123", "secret12", 1_000)? == RegisterOutcome::Registered);
        ensure!(store.register("userkey123", "other123", 1_000)? == RegisterOutcome::AlreadyExists);
        ensure!(store.login("userkey123", "secret12", 1_000)? == LoginOutcome::Succeeded);
        ensure!(store.login("userkey123", "wrongpass", 1_000)? == LoginOutcome::InvalidCredentials);
        ensure!(store.login("missing", "secret12", 1_000)? == LoginOutcome::InvalidCredentials);
        Ok(())
    }

    #[test]
    fn repeated_failures_lock_the_account_temporarily() -> Result<()> {
        let (_directory, store) = store()?;
        store.register("lockkey123", "secret12", 0)?;
        for _ in 0..MAX_LOGIN_ATTEMPTS {
            ensure!(store.login("lockkey123", "bad", 0)? == LoginOutcome::InvalidCredentials);
        }
        ensure!(store.login("lockkey123", "secret12", 0)? == LoginOutcome::Locked);
        ensure!(
            store.login("lockkey123", "secret12", LOGIN_LOCK_MS + 1)? == LoginOutcome::Succeeded
        );
        Ok(())
    }

    #[test]
    fn legacy_default_password_is_seeded_only_once() -> Result<()> {
        let (_directory, store) = store()?;
        let keys = vec!["legacy_a".to_string(), "legacy_b".to_string()];
        ensure!(store.seed_legacy_default_passwords(&keys, 0)? == 2);
        ensure!(store.seed_legacy_default_passwords(&keys, 0)? == 0);
        // 标记写入后，不会给后来新增的 Bark Key 补默认口令。
        ensure!(store.seed_legacy_default_passwords(&["new_key".to_string()], 0)? == 0);
        ensure!(store.login("legacy_a", "bark", 0)? == LoginOutcome::Succeeded);
        ensure!(store.login("new_key", "bark", 0)? == LoginOutcome::InvalidCredentials);
        Ok(())
    }

    #[test]
    fn reset_code_flow_changes_the_password_once() -> Result<()> {
        let (_directory, store) = store()?;
        store.register("resetkey1", "secret12", 0)?;
        ensure!(
            store.request_reset_code("resetkey1", "123456", 10_000)?
                == ResetRequestOutcome::CodeCreated
        );
        ensure!(
            store.request_reset_code("resetkey1", "123456", 20_000)?
                == ResetRequestOutcome::Throttled
        );
        ensure!(
            store.reset_password("resetkey1", "000000", "newpass12", 11_000)?
                == ResetOutcome::Invalid
        );
        ensure!(
            store.reset_password("resetkey1", "123456", "newpass12", 12_000)?
                == ResetOutcome::Reset
        );
        // 验证码是一次性的
        ensure!(
            store.reset_password("resetkey1", "123456", "another12", 13_000)?
                == ResetOutcome::Invalid
        );
        ensure!(store.login("resetkey1", "secret12", 14_000)? == LoginOutcome::InvalidCredentials);
        ensure!(store.login("resetkey1", "newpass12", 14_000)? == LoginOutcome::Succeeded);
        Ok(())
    }

    #[test]
    fn reset_code_expires_and_attempts_are_limited() -> Result<()> {
        let (_directory, store) = store()?;
        store.register("expirekey", "secret12", 0)?;
        store.request_reset_code("expirekey", "111111", 0)?;
        ensure!(
            store.reset_password("expirekey", "111111", "newpass12", RESET_CODE_TTL_MS + 1)?
                == ResetOutcome::Expired
        );
        store.request_reset_code("expirekey", "222222", RESET_CODE_COOLDOWN_MS + 1_000)?;
        for attempt in 0..MAX_RESET_ATTEMPTS {
            ensure!(
                store.reset_password("expirekey", "000000", "newpass12", 100_000 + attempt)?
                    == ResetOutcome::Invalid
            );
        }
        ensure!(
            store.reset_password("expirekey", "222222", "newpass12", 200_000)?
                == ResetOutcome::TooManyAttempts
        );
        Ok(())
    }

    #[test]
    fn password_policy_requires_six_or_more_characters() {
        assert!(validate_password("12345").is_err());
        assert!(validate_password("123456").is_ok());
        assert!(validate_password("      ").is_err());
        assert!(validate_password(&"x".repeat(129)).is_err());
    }
}
