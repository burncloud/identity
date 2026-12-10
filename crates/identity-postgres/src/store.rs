use identity::model::{KeyHash, KeyPrefix, StoredKey};
use kernel::model::{AccountId, KeyId, UnixMillis};
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::{Row, SqlSafeStr};

use crate::StoreError;

mod listing;

pub use listing::KeySummary;

/// 表上分开存放的密钥状态。`revoke` 和 `disable` 只把 `active` 比较并交换成对应状态。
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
    pub(crate) pool: sqlx::PgPool,
}

impl PostgresKeys {
    /// 使用已经连上的池。调用方接着执行 [`Self::migrate`]。
    #[must_use]
    pub const fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    /// 执行本 crate 的迁移。已经执行过的版本会再成功一次。
    ///
    /// 迁移写入 sqlx 默认表 `_sqlx_migrations`。与 billing 共用同一数据库时，必须给 identity 单独的 schema。
    ///
    /// # Errors
    ///
    /// 迁移失败时返回 [`StoreError::Migrate`]。
    pub async fn migrate(&self) -> Result<(), StoreError> {
        Migrator::with_migrations(vec![
            Migration::new(
                1,
                "api_keys".into(),
                MigrationType::Simple,
                include_str!("../migrations/0001_api_keys.sql").into_sql_str(),
                false,
            ),
            Migration::new(
                2,
                "customer_types".into(),
                MigrationType::Simple,
                include_str!("../migrations/0002_customer_types.sql").into_sql_str(),
                false,
            ),
        ])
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

    /// 把状态从 `active` 比较并交换成 `revoked`。不会把 `disabled` 改成 `revoked`。
    ///
    /// # Errors
    ///
    /// 没有这个 `KeyId` 时返回 [`StoreError::NotFound`]。已经不是 `active` 时返回 [`StoreError::AlreadyInactive`]。数据库失败时返回 [`StoreError::Database`]。
    pub async fn revoke(&self, key: &KeyId) -> Result<(), StoreError> {
        self.cas_inactive(key, "revoked").await
    }

    /// 把状态从 `active` 比较并交换成 `disabled`。不会把 `revoked` 改成 `disabled`。
    ///
    /// # Errors
    ///
    /// 没有这个 `KeyId` 时返回 [`StoreError::NotFound`]。已经不是 `active` 时返回 [`StoreError::AlreadyInactive`]。数据库失败时返回 [`StoreError::Database`]。
    pub async fn disable(&self, key: &KeyId) -> Result<(), StoreError> {
        self.cas_inactive(key, "disabled").await
    }

    async fn cas_inactive(&self, key: &KeyId, status: &'static str) -> Result<(), StoreError> {
        let updated =
            sqlx::query("UPDATE api_keys SET status = $2 WHERE key_id = $1 AND status = 'active'")
                .bind(key.0.as_str())
                .bind(status)
                .execute(&self.pool)
                .await
                .map_err(database)?;
        if updated.rows_affected() == 1 {
            return Ok(());
        }
        let mut tx = self.pool.begin().await.map_err(database)?;
        let current: Option<String> =
            sqlx::query_scalar("SELECT status FROM api_keys WHERE key_id = $1 FOR UPDATE")
                .bind(key.0.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(database)?;
        let outcome = match current {
            None => Err(StoreError::NotFound),
            Some(value) => match parse_status(&value) {
                Ok(KeyStatus::Active) => {
                    sqlx::query(
                        "UPDATE api_keys SET status = $2 WHERE key_id = $1 AND status = 'active'",
                    )
                    .bind(key.0.as_str())
                    .bind(status)
                    .execute(&mut *tx)
                    .await
                    .map_err(database)?;
                    tx.commit().await.map_err(database)?;
                    return Ok(());
                }
                Ok(KeyStatus::Revoked | KeyStatus::Disabled) => Err(StoreError::AlreadyInactive),
                Err(error) => Err(error),
            },
        };
        tx.rollback().await.map_err(database)?;
        outcome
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
pub(crate) async fn dump_rows(keys: &PostgresKeys) -> String {
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT key_id || account || hash || prefix || status FROM api_keys")
            .fetch_all(&keys.pool)
            .await
            .expect("dump");
    rows.join("")
}

#[cfg(test)]
mod tests {
    use identity::model::{KeyHash, KeyPrefix, StoredKey};
    use kernel::model::{AccountId, KeyId, UnixMillis};

    use super::{KeyRecord, KeyStatus, PostgresKeys};
    use crate::{generate_key, StoreError};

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
            StoreError::AlreadyInactive => "inactive",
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

    async fn apply(keys: &PostgresKeys, key: &KeyId, status: KeyStatus) -> Result<(), StoreError> {
        match status {
            KeyStatus::Revoked => keys.revoke(key).await,
            KeyStatus::Disabled => keys.disable(key).await,
            KeyStatus::Active => panic!("active is not a transition"),
        }
    }

    #[test]
    fn active_status_changes_once_and_plaintext_stays_out_of_the_table() {
        runtime().block_on(async {
            let keys = migrated().await;
            for (first, second) in [
                (KeyStatus::Revoked, KeyStatus::Disabled),
                (KeyStatus::Disabled, KeyStatus::Revoked),
            ] {
                let generated = generate_key().expect("generate");
                let plain = generated.plaintext.0.clone();
                let key = generated.stored.key.clone();
                keys.insert(&KeyRecord {
                    stored: generated.stored,
                    account: AccountId("acct".to_owned()),
                    status: KeyStatus::Active,
                    created_at: UnixMillis(7),
                })
                .await
                .expect("insert");
                apply(&keys, &key, first).await.expect("first");
                assert_eq!(keys.get(&key).await.expect("get").status, first);
                assert_eq!(
                    class(&apply(&keys, &key, first).await.expect_err("again")),
                    "inactive"
                );
                assert_eq!(
                    keys.get(&key).await.expect("get after again").status,
                    first
                );
                assert_eq!(
                    class(&apply(&keys, &key, second).await.expect_err("cross")),
                    "inactive"
                );
                assert_eq!(
                    keys.get(&key).await.expect("get after cross").status,
                    first
                );
                let blob = column(
                    &keys,
                    "SELECT concat_ws(chr(10), key_id, account, hash, prefix, status, created_at::text) FROM api_keys",
                )
                .await
                .join("\n");
                assert!(!blob.contains(&plain), "plaintext stored");
            }
            let missing = KeyId("missing".to_owned());
            assert_eq!(
                class(&keys.revoke(&missing).await.expect_err("revoke")),
                "missing"
            );
            assert_eq!(
                class(&keys.disable(&missing).await.expect_err("disable")),
                "missing"
            );
        });
    }

    #[test]
    fn cas_inactive_retries_when_active_row_appears_after_zero_row_update() {
        runtime().block_on(async {
            let keys = migrated().await;
            sqlx::query(
                "CREATE FUNCTION insert_key_after_update() RETURNS trigger LANGUAGE plpgsql AS $$ \
                 BEGIN \
                 INSERT INTO api_keys (key_id, account, hash, prefix, status, created_at) \
                 VALUES (TG_ARGV[0], 'acct', TG_ARGV[1], 'pre', TG_ARGV[2], 7) \
                 ON CONFLICT (key_id) DO NOTHING; \
                 RETURN NULL; \
                 END; $$",
            )
            .execute(&keys.pool)
            .await
            .expect("create trigger fn");
            for (trigger_sql, key_id, op, expect_ok, expect_status) in [
                (
                    "CREATE TRIGGER insert_after_update AFTER UPDATE ON api_keys FOR EACH STATEMENT EXECUTE FUNCTION insert_key_after_update('race-revoke', 'race-revoke-hash', 'active')",
                    "race-revoke",
                    KeyStatus::Revoked,
                    true,
                    KeyStatus::Revoked,
                ),
                (
                    "CREATE TRIGGER insert_after_update AFTER UPDATE ON api_keys FOR EACH STATEMENT EXECUTE FUNCTION insert_key_after_update('race-disable', 'race-disable-hash', 'active')",
                    "race-disable",
                    KeyStatus::Disabled,
                    true,
                    KeyStatus::Disabled,
                ),
                (
                    "CREATE TRIGGER insert_after_update AFTER UPDATE ON api_keys FOR EACH STATEMENT EXECUTE FUNCTION insert_key_after_update('race-revoked', 'race-revoked-hash', 'revoked')",
                    "race-revoked",
                    KeyStatus::Disabled,
                    false,
                    KeyStatus::Revoked,
                ),
            ] {
                sqlx::query(trigger_sql)
                    .execute(&keys.pool)
                    .await
                    .expect("create trigger");
                let key = KeyId(key_id.to_owned());
                let result = apply(&keys, &key, op).await;
                sqlx::query("DROP TRIGGER insert_after_update ON api_keys")
                    .execute(&keys.pool)
                    .await
                    .expect("drop trigger");
                if expect_ok {
                    result.expect("retry after active row appears");
                } else {
                    assert_eq!(class(&result.expect_err("already inactive")), "inactive");
                }
                assert_eq!(keys.get(&key).await.expect("get").status, expect_status);
            }
        });
    }

    #[test]
    fn concurrent_revoke_and_disable_only_transitions_once() {
        runtime().block_on(async {
            let keys = migrated().await;
            for round in 0..4_usize {
                let id = format!("concurrent-{round}");
                let hash = format!("concurrent-hash-{round}");
                let key = KeyId(id.clone());
                keys.insert(&record(&id, &hash, KeyStatus::Active))
                    .await
                    .expect("insert");
                let revoke_keys = PostgresKeys::new(keys.pool.clone());
                let disable_keys = PostgresKeys::new(keys.pool.clone());
                let revoke_key = key.clone();
                let disable_key = key.clone();
                let revoke_task =
                    tokio::spawn(async move { revoke_keys.revoke(&revoke_key).await });
                let disable_task =
                    tokio::spawn(async move { disable_keys.disable(&disable_key).await });
                let revoke_res = revoke_task.await.expect("revoke join");
                let disable_res = disable_task.await.expect("disable join");
                let final_status = keys.get(&key).await.expect("get").status;
                match (revoke_res, disable_res) {
                    (Ok(()), Err(StoreError::AlreadyInactive)) => {
                        assert_eq!(final_status, KeyStatus::Revoked);
                    }
                    (Err(StoreError::AlreadyInactive), Ok(())) => {
                        assert_eq!(final_status, KeyStatus::Disabled);
                    }
                    (left, right) => {
                        panic!("unexpected concurrent results: ({left:?}, {right:?})");
                    }
                }
            }
        });
    }
}
