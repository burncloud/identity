use identity::model::{KeyHash, KeyPrefix, StoredKey};
use kernel::model::{AccountId, KeyId, UnixMillis};
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::{Row, SqlSafeStr};

use crate::StoreError;

/// 表上分开存放的密钥状态。本层只读写这三态，不执行吊销或禁用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyStatus {
    Active,
    Revoked,
    Disabled,
}

/// 一行密钥：`StoredKey`、账户、状态和创建时间。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRecord {
    pub stored: StoredKey,
    pub account: AccountId,
    pub status: KeyStatus,
    pub created_at: UnixMillis,
}

/// `api_keys` 表。只保存哈希和展示用前缀，不保存完整明文。
pub struct PostgresKeys {
    pool: sqlx::PgPool,
}

impl PostgresKeys {
    /// 使用已经连上的池。调用方接着执行 [`Self::migrate`]。
    #[must_use]
    pub const fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    /// 执行本 crate 的迁移。已经执行过的版本会再成功一次。
    ///
    /// # Errors
    ///
    /// 迁移失败时返回 [`StoreError::Migrate`]。
    pub async fn migrate(&self) -> Result<(), StoreError> {
        Migrator::with_migrations(vec![Migration::new(
            1,
            "api_keys".into(),
            MigrationType::Simple,
            include_str!("../migrations/0001_api_keys.sql").into_sql_str(),
            false,
        )])
        .run(&self.pool)
        .await
        .map_err(|error| StoreError::Migrate(Box::new(error)))
    }

    /// 插入一行。不检查账户是否已开户，也不接受完整明文。
    ///
    /// # Errors
    ///
    /// `KeyId` 已存在时返回 [`StoreError::DuplicateKey`]。哈希已存在时返回 [`StoreError::DuplicateHash`]。
    /// 创建时间不能放进 `BIGINT` 时返回 [`StoreError::ClockOutOfRange`]。数据库失败时返回 [`StoreError::Database`]。
    pub async fn insert(&self, record: &KeyRecord) -> Result<(), StoreError> {
        let created_at =
            i64::try_from(record.created_at.0).map_err(|_| StoreError::ClockOutOfRange)?;
        sqlx::query(
            "INSERT INTO api_keys (key_id, account, hash, prefix, status, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(record.stored.key.0.as_str())
        .bind(record.account.0.as_str())
        .bind(record.stored.hash.0.as_str())
        .bind(record.stored.prefix.0.as_str())
        .bind(status_code(record.status))
        .bind(created_at)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(map_insert)
    }

    /// 按 `KeyId` 读取一行。
    ///
    /// # Errors
    ///
    /// 没有这个 `KeyId` 时返回 [`StoreError::NotFound`]。读到无法识别的状态时返回 [`StoreError::UnknownStatus`]。
    /// 创建时间不合法时返回 [`StoreError::ClockOutOfRange`]。数据库失败时返回 [`StoreError::Database`]。
    pub async fn get(&self, key: &KeyId) -> Result<KeyRecord, StoreError> {
        let row = sqlx::query(
            "SELECT key_id, account, hash, prefix, status, created_at FROM api_keys WHERE key_id = $1",
        )
        .bind(key.0.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(database)?;
        match row {
            Some(row) => record_from_row(&row),
            None => Err(StoreError::NotFound),
        }
    }
}

fn status_code(status: KeyStatus) -> &'static str {
    match status {
        KeyStatus::Active => "active",
        KeyStatus::Revoked => "revoked",
        KeyStatus::Disabled => "disabled",
    }
}

fn parse_status(value: &str) -> Result<KeyStatus, StoreError> {
    match value {
        "active" => Ok(KeyStatus::Active),
        "revoked" => Ok(KeyStatus::Revoked),
        "disabled" => Ok(KeyStatus::Disabled),
        _ => Err(StoreError::UnknownStatus),
    }
}

fn record_from_row(row: &sqlx::postgres::PgRow) -> Result<KeyRecord, StoreError> {
    let created_at: i64 = row.try_get("created_at").map_err(database)?;
    let status: String = row.try_get("status").map_err(database)?;
    Ok(KeyRecord {
        stored: StoredKey {
            key: KeyId(row.try_get("key_id").map_err(database)?),
            hash: KeyHash(row.try_get("hash").map_err(database)?),
            prefix: KeyPrefix(row.try_get("prefix").map_err(database)?),
        },
        account: AccountId(row.try_get("account").map_err(database)?),
        status: parse_status(&status)?,
        created_at: UnixMillis(u64::try_from(created_at).map_err(|_| StoreError::ClockOutOfRange)?),
    })
}

fn map_insert(error: sqlx::Error) -> StoreError {
    let name = error
        .as_database_error()
        .filter(|db| db.is_unique_violation())
        .and_then(|db| db.constraint().map(str::to_owned));
    match name.as_deref() {
        Some("api_keys_pkey") => StoreError::DuplicateKey,
        Some("api_keys_hash_key") => StoreError::DuplicateHash,
        Some(_) | None => StoreError::Database(Box::new(error)),
    }
}

fn database(error: sqlx::Error) -> StoreError {
    StoreError::Database(Box::new(error))
}

#[cfg(test)]
mod tests {
    use identity::model::{KeyHash, KeyPrefix, StoredKey};
    use kernel::model::{AccountId, KeyId, UnixMillis};

    use super::{KeyRecord, KeyStatus, PostgresKeys};
    use crate::StoreError;

    fn record(key: &str, hash: &str, status: KeyStatus) -> KeyRecord {
        KeyRecord {
            stored: StoredKey {
                key: KeyId(key.to_owned()),
                hash: KeyHash(hash.to_owned()),
                prefix: KeyPrefix("p".to_owned()),
            },
            account: AccountId("a".to_owned()),
            status,
            created_at: UnixMillis(1),
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .enable_io()
            .enable_time()
            .build()
            .expect("runtime")
    }

    fn class(error: &StoreError) -> &'static str {
        match error {
            StoreError::NotFound => "missing",
            StoreError::DuplicateKey => "key",
            StoreError::DuplicateHash => "hash",
            StoreError::ClockOutOfRange => "clock",
            StoreError::UnknownStatus | StoreError::Database(_) | StoreError::Migrate(_) => "other",
        }
    }

    async fn migrated() -> PostgresKeys {
        let pool = crate::testdb::schema_pool(&crate::testdb::database_url()).await;
        let keys = PostgresKeys::new(pool);
        keys.migrate().await.expect("migrate");
        keys
    }

    async fn column(keys: &PostgresKeys, sql: &'static str) -> Vec<String> {
        sqlx::query_scalar(sql)
            .fetch_all(&keys.pool)
            .await
            .expect("query")
    }

    #[test]
    fn stores_hash_prefix_and_status_without_plaintext() {
        runtime().block_on(async {
            let keys = migrated().await;
            keys.migrate().await.expect("again");
            assert_eq!(
                column(
                    &keys,
                    "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'api_keys' ORDER BY column_name",
                )
                .await
                .join(","),
                "account,created_at,hash,key_id,prefix,status"
            );
            let plaintext = "!";
            for (key, hash, status) in [
                ("1", "h", KeyStatus::Active),
                ("2", "i", KeyStatus::Revoked),
                ("3", "j", KeyStatus::Disabled),
            ] {
                let row = record(key, hash, status);
                keys.insert(&row).await.expect("insert");
                assert_eq!(keys.get(&row.stored.key).await.expect("get"), row);
            }
            for (key, hash, expect) in [("1", "x", "key"), ("4", "h", "hash")] {
                let error = keys
                    .insert(&record(key, hash, KeyStatus::Active))
                    .await
                    .expect_err("conflict");
                assert_eq!(class(&error), expect);
            }
            assert_eq!(
                class(&keys.get(&KeyId("9".to_owned())).await.expect_err("missing")),
                "missing"
            );
            let mut late = record("5", "z", KeyStatus::Active);
            late.created_at = UnixMillis(u64::MAX);
            assert_eq!(
                class(&keys.insert(&late).await.expect_err("clock")),
                "clock"
            );
            assert!(column(
                &keys,
                "SELECT concat_ws(chr(10), key_id, account, hash, prefix, status, created_at::text) FROM api_keys",
            )
            .await
            .iter()
            .all(|text| !text.contains(plaintext)));
            assert_eq!(
                column(&keys, "SELECT status FROM api_keys ORDER BY key_id")
                    .await
                    .join(","),
                "active,revoked,disabled"
            );
        });
    }
}
