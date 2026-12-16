use identity::model::KeyPrefix;
use kernel::model::{AccountId, KeyId, UnixMillis};
use sqlx::Row;

use super::{database, parse_status, KeyStatus, PostgresKeys};
use crate::StoreError;

/// 控制台列 key 用的一行：`KeyId`、展示用前缀、状态和创建时间。不含哈希，不含明文。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySummary {
    /// 密钥标识。
    pub key: KeyId,
    /// 展示用前缀，不参与校验。
    pub prefix: KeyPrefix,
    /// 当前密钥状态。
    pub status: KeyStatus,
    /// 密钥创建时间。
    pub created_at: UnixMillis,
}

impl PostgresKeys {
    /// 只读：列出一个账户的全部 key，从新到旧，创建时间相同的按 `KeyId` 从大到小。
    ///
    /// 只返回该账户自己的行；状态保持原样，已吊销和已禁用的也在列表里。账户没有 key 时返回空列表。
    ///
    /// # Errors
    ///
    /// 读到无法识别的状态时返回 [`StoreError::UnknownStatus`]。创建时间不合法时返回 [`StoreError::ClockOutOfRange`]。
    /// 数据库失败时返回 [`StoreError::Database`]。
    pub async fn list_by_account(
        &self,
        account: &AccountId,
    ) -> Result<Vec<KeySummary>, StoreError> {
        let rows = sqlx::query(
            "SELECT key_id, prefix, status, created_at FROM api_keys WHERE account = $1 ORDER BY created_at DESC, key_id DESC",
        )
        .bind(account.0.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(database)?;
        rows.iter().map(summary_from_row).collect()
    }
}

fn summary_from_row(row: &sqlx::postgres::PgRow) -> Result<KeySummary, StoreError> {
    let created_at: i64 = row.try_get("created_at").map_err(database)?;
    let status: String = row.try_get("status").map_err(database)?;
    Ok(KeySummary {
        key: KeyId::new(row.try_get("key_id").map_err(database)?),
        prefix: KeyPrefix::new(row.try_get("prefix").map_err(database)?),
        status: parse_status(&status)?,
        created_at: UnixMillis::new(
            u64::try_from(created_at).map_err(|_| StoreError::ClockOutOfRange)?,
        ),
    })
}

#[cfg(test)]
mod tests {
    use identity::model::{KeyHash, KeyPrefix, StoredKey};
    use kernel::model::{AccountId, KeyId, UnixMillis};

    use super::KeySummary;
    use crate::{KeyRecord, KeyStatus, PostgresKeys, StoreError};

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .enable_io()
            .enable_time()
            .build()
            .expect("runtime")
    }

    async fn migrated() -> PostgresKeys {
        let pool = crate::testdb::schema_pool(&crate::testdb::database_url()).await;
        let keys = PostgresKeys::new(pool);
        keys.migrate().await.expect("migrate");
        keys
    }

    fn account(name: &str) -> AccountId {
        AccountId::new(name.to_owned())
    }

    fn record(owner: &str, key: &str, created_at: u64) -> KeyRecord {
        KeyRecord {
            stored: StoredKey::new(
                KeyId::new(key.to_owned()),
                KeyHash::new(format!("hash-of-{key}")),
                KeyPrefix::new(format!("pre-{key}")),
            ),
            account: account(owner),
            status: KeyStatus::Active,
            created_at: UnixMillis::new(created_at),
        }
    }

    fn summary(key: &str, status: KeyStatus, created_at: u64) -> KeySummary {
        KeySummary {
            key: KeyId::new(key.to_owned()),
            prefix: KeyPrefix::new(format!("pre-{key}")),
            status,
            created_at: UnixMillis::new(created_at),
        }
    }

    #[test]
    fn lists_only_the_accounts_keys_newest_first_with_every_status() {
        runtime().block_on(async {
            let keys = migrated().await;
            for row in [
                record("a", "k1", 10),
                record("a", "k2", 30),
                record("b", "k3", 20),
                record("a", "k4", 20),
                record("a", "k5", 20),
                record("a", "k6", 0),
            ] {
                keys.insert(&row).await.expect("insert");
            }
            keys.revoke(&KeyId::new("k1".to_owned()))
                .await
                .expect("revoke");
            keys.disable(&KeyId::new("k4".to_owned()))
                .await
                .expect("disable");
            assert_eq!(
                keys.list_by_account(&account("a")).await.expect("list a"),
                vec![
                    summary("k2", KeyStatus::Active, 30),
                    summary("k5", KeyStatus::Active, 20),
                    summary("k4", KeyStatus::Disabled, 20),
                    summary("k1", KeyStatus::Revoked, 10),
                    summary("k6", KeyStatus::Active, 0),
                ]
            );
            assert_eq!(
                keys.list_by_account(&account("b")).await.expect("list b"),
                vec![summary("k3", KeyStatus::Active, 20)]
            );
            assert_eq!(
                keys.list_by_account(&account("nobody"))
                    .await
                    .expect("list nobody"),
                vec![]
            );
        });
    }

    #[test]
    fn listing_never_carries_the_hash_or_the_plaintext() {
        runtime().block_on(async {
            let keys = migrated().await;
            let generated = crate::generate_key().expect("generate");
            let secret = generated.plaintext.0.clone();
            let hash = generated.stored.hash.0.clone();
            keys.insert(&KeyRecord {
                stored: generated.stored,
                account: account("a"),
                status: KeyStatus::Active,
                created_at: UnixMillis::new(5),
            })
            .await
            .expect("insert");
            let listed = keys.list_by_account(&account("a")).await.expect("list");
            assert_eq!(listed.len(), 1);
            let text = format!("{listed:?}");
            assert!(!text.contains(&secret) && !text.contains(&hash));
            assert_eq!(listed[0].prefix.0.len(), 8);
        });
    }

    #[test]
    fn listing_rejects_rows_it_cannot_read() {
        runtime().block_on(async {
            let keys = migrated().await;
            keys.insert(&record("a", "k1", 1)).await.expect("insert");
            sqlx::query("ALTER TABLE api_keys DROP CONSTRAINT api_keys_status_check")
                .execute(&keys.pool)
                .await
                .expect("drop check");
            sqlx::query("UPDATE api_keys SET status = 'weird'")
                .execute(&keys.pool)
                .await
                .expect("update");
            assert!(matches!(
                keys.list_by_account(&account("a")).await,
                Err(StoreError::UnknownStatus)
            ));
        });
    }

    #[test]
    fn listing_rejects_negative_created_at_with_clock_out_of_range() {
        runtime().block_on(async {
            let keys = migrated().await;
            keys.insert(&record("a", "k1", 10)).await.expect("insert a");
            keys.insert(&record("b", "k2", 20)).await.expect("insert b");
            sqlx::query("ALTER TABLE api_keys DROP CONSTRAINT api_keys_created_at_check")
                .execute(&keys.pool)
                .await
                .expect("drop created_at check");
            sqlx::query(
                "INSERT INTO api_keys (key_id, account, hash, prefix, status, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind("k-neg")
            .bind("a")
            .bind("hash-of-k-neg")
            .bind("pre-kneg")
            .bind("active")
            .bind(-1_i64)
            .execute(&keys.pool)
            .await
            .expect("insert negative created_at");
            let result = keys.list_by_account(&account("a")).await;
            assert!(
                matches!(result, Err(StoreError::ClockOutOfRange)),
                "expected ClockOutOfRange, got {result:?}"
            );
            assert_eq!(
                keys.list_by_account(&account("b")).await.expect("list b"),
                vec![summary("k2", KeyStatus::Active, 20)]
            );
        });
    }
}
