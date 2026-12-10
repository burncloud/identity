use std::future::Future;

use identity::errors::{KeyLifecycleError, KeyLifecycleRejection};
use identity::model::{IssuedKey, KeyHash, KeyLimit, Principal};
use identity::ports::{ApiKeys, KeyLifecycle};
use kernel::model::{AccountId, KeyId, UnixMillis};
use kernel::ports::Clock;

use crate::{
    generate_key, hash_plaintext, key_hashes_equal, plaintext_key_id, GenerateError, KeyRecord,
    KeyStatus, PostgresKeys, StoreError,
};

const DUMMY_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// 账户当前能否发 key。本 crate 不查询 billing。`Ok(false)` 表示不能发，`Err` 只表示查询失败。
pub trait Accounts: Send + Sync {
    /// 查询账户发 key 资格失败时的错误类型。
    type Error: core::error::Error + Send + Sync + 'static;

    /// # Errors
    ///
    /// 查询账户失败时返回 `Self::Error`。
    fn can_issue(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send;
}

/// 发 key、校验、吊销或禁用时，存储或端口失败。
#[derive(Debug, thiserror::Error)]
pub enum KeyServiceError<E> {
    /// 密钥存储读写失败。
    #[error(transparent)]
    Store(#[from] StoreError),
    /// 生成密钥材料失败。
    #[error(transparent)]
    Material(#[from] GenerateError),
    /// 账户发 key 资格查询失败。
    #[error("账户查询失败")]
    Accounts(#[source] E),
}

/// Postgres 上的发 key、校验、吊销和禁用。
///
/// 哈希是完整明文 `UTF-8` 字节的 `SHA-256`，小写十六进制，比较用 [`key_hashes_equal`]（`subtle` 常量时间比较）。完整明文只出现在 [`IssuedKey`] 里。[`ApiKeys::limit`] 一律返回 `Ok(None)`。
pub struct PostgresKeyService<C, A> {
    keys: PostgresKeys,
    clock: C,
    accounts: A,
}

impl<C, A> PostgresKeyService<C, A> {
    /// 使用已经迁移的存储、时钟和账户端口。
    #[must_use]
    pub const fn new(keys: PostgresKeys, clock: C, accounts: A) -> Self {
        Self {
            keys,
            clock,
            accounts,
        }
    }
}

impl<C, A> PostgresKeyService<C, A>
where
    A: Accounts,
{
    async fn insert_issued(
        &self,
        account: &AccountId,
        created_at: UnixMillis,
    ) -> Result<IssuedKey, KeyLifecycleError<KeyServiceError<A::Error>>> {
        match self.insert_once(account, created_at).await {
            Ok(issued) => Ok(issued),
            Err(KeyLifecycleError::Storage(KeyServiceError::Store(
                StoreError::DuplicateKey | StoreError::DuplicateHash,
            ))) => self.insert_once(account, created_at).await,
            Err(error) => Err(error),
        }
    }

    async fn insert_once(
        &self,
        account: &AccountId,
        created_at: UnixMillis,
    ) -> Result<IssuedKey, KeyLifecycleError<KeyServiceError<A::Error>>> {
        let generated = generate_key().map_err(material)?;
        let issued = IssuedKey {
            key: generated.stored.key.clone(),
            plaintext: generated.plaintext,
            prefix: generated.stored.prefix.clone(),
        };
        self.keys
            .insert(&KeyRecord {
                stored: generated.stored,
                account: account.clone(),
                status: KeyStatus::Active,
                created_at,
            })
            .await
            .map_err(storage)?;
        Ok(issued)
    }
}

impl<C, A> KeyLifecycle for PostgresKeyService<C, A>
where
    C: Clock + Sync,
    A: Accounts,
{
    type Error = KeyServiceError<A::Error>;

    async fn issue(
        &self,
        account: &AccountId,
    ) -> Result<IssuedKey, KeyLifecycleError<Self::Error>> {
        match self.accounts.can_issue(account).await {
            Ok(true) => self.insert_issued(account, self.clock.now()).await,
            Ok(false) => Err(reject(KeyLifecycleRejection::AccountUnavailable)),
            Err(error) => Err(KeyLifecycleError::Storage(KeyServiceError::Accounts(error))),
        }
    }

    async fn revoke(&self, key: &KeyId) -> Result<(), KeyLifecycleError<Self::Error>> {
        map_status(self.keys.revoke(key).await)
    }

    async fn disable(&self, key: &KeyId) -> Result<(), KeyLifecycleError<Self::Error>> {
        map_status(self.keys.disable(key).await)
    }
}

impl<C, A> ApiKeys for PostgresKeyService<C, A>
where
    C: Sync,
    A: Sync,
{
    type Error = StoreError;

    async fn authenticate(&self, key: &str) -> Result<Option<Principal>, Self::Error> {
        let Some(key_id) = plaintext_key_id(key) else {
            return Ok(None);
        };
        let computed = hash_plaintext(key);
        let record = match self.keys.get(&key_id).await {
            Ok(record) => record,
            Err(StoreError::NotFound) => {
                let matched = key_hashes_equal(&computed, &KeyHash(DUMMY_HASH.to_owned()));
                let _matched = std::hint::black_box(matched);
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let matched = key_hashes_equal(&computed, &record.stored.hash);
        if matched && record.status == KeyStatus::Active {
            Ok(Some(Principal {
                account: record.account,
                key: record.stored.key,
            }))
        } else {
            Ok(None)
        }
    }

    fn limit(
        &self,
        _key: &KeyId,
    ) -> impl Future<Output = Result<Option<KeyLimit>, Self::Error>> + Send {
        let _ = self;
        std::future::ready(Ok(None))
    }
}

fn storage<E>(error: StoreError) -> KeyLifecycleError<KeyServiceError<E>> {
    KeyLifecycleError::Storage(KeyServiceError::Store(error))
}

fn material<E>(error: GenerateError) -> KeyLifecycleError<KeyServiceError<E>> {
    KeyLifecycleError::Storage(KeyServiceError::Material(error))
}

fn reject<E>(reason: KeyLifecycleRejection) -> KeyLifecycleError<KeyServiceError<E>> {
    KeyLifecycleError::Rejected(reason)
}

fn map_status<E>(
    result: Result<(), StoreError>,
) -> Result<(), KeyLifecycleError<KeyServiceError<E>>> {
    match result {
        Ok(()) => Ok(()),
        Err(StoreError::NotFound) => Err(reject(KeyLifecycleRejection::UnknownKey)),
        Err(StoreError::AlreadyInactive) => Err(reject(KeyLifecycleRejection::AlreadyInactive)),
        Err(error) => Err(storage(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use identity::errors::{KeyLifecycleError, KeyLifecycleRejection};
    use identity::ports::{ApiKeys, KeyLifecycle};
    use kernel::model::{AccountId, KeyId, UnixMillis};
    use kernel::ports::Clock;

    use super::{Accounts, KeyServiceError, PostgresKeyService};
    use crate::store::dump_rows;
    use crate::KeyStatus::{Disabled, Revoked};
    use crate::{KeyStatus, PostgresKeys};
    use KeyLifecycleRejection::{AccountUnavailable, AlreadyInactive, UnknownKey};

    struct FixedClock(UnixMillis);
    impl Clock for FixedClock {
        fn now(&self) -> UnixMillis {
            self.0
        }
    }

    struct Gate(Arc<AtomicBool>);
    impl Accounts for Gate {
        type Error = Infallible;
        fn can_issue(
            &self,
            _account: &AccountId,
        ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send {
            std::future::ready(Ok(self.0.load(Ordering::Relaxed)))
        }
    }

    #[derive(Debug, PartialEq, Eq, thiserror::Error)]
    #[error("accounts failed")]
    struct AccountsDown;

    struct FailingAccounts;
    impl Accounts for FailingAccounts {
        type Error = AccountsDown;
        fn can_issue(
            &self,
            _account: &AccountId,
        ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send {
            std::future::ready(Err(AccountsDown))
        }
    }

    type Svc = PostgresKeyService<FixedClock, Gate>;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .enable_io()
            .enable_time()
            .build()
            .expect("runtime")
    }

    fn must_reject<T, E>(result: &Result<T, KeyLifecycleError<E>>) -> KeyLifecycleRejection {
        match result {
            Err(KeyLifecycleError::Rejected(reason)) => *reason,
            Err(_) | Ok(_) => panic!("not rejected"),
        }
    }

    async fn migrated() -> PostgresKeys {
        let keys =
            PostgresKeys::new(crate::testdb::schema_pool(&crate::testdb::database_url()).await);
        keys.migrate().await.expect("migrate");
        keys
    }

    async fn auth(service: &Svc, key: &str) -> Option<(AccountId, KeyId)> {
        service
            .authenticate(key)
            .await
            .expect("auth")
            .map(|item| (item.account, item.key))
    }

    async fn status(service: &Svc, key: &KeyId) -> KeyStatus {
        service.keys.get(key).await.expect("get").status
    }

    async fn stops(service: &Svc, key: &KeyId, kinds: &[KeyStatus], reason: KeyLifecycleRejection) {
        for kind in kinds {
            let result = match kind {
                Revoked => service.revoke(key).await,
                Disabled => service.disable(key).await,
                KeyStatus::Active => panic!("active"),
            };
            assert_eq!(must_reject(&result), reason);
        }
    }

    #[allow(clippy::manual_assert_eq, reason = "失败输出不必展开明文旁边的材料")]
    #[test]
    fn lifecycle_issues_authenticates_and_stops_keys() {
        runtime().block_on(async {
            let account = AccountId("acct".to_owned());
            let open = Arc::new(AtomicBool::new(true));
            let service = Svc::new(
                migrated().await,
                FixedClock(UnixMillis(42)),
                Gate(Arc::clone(&open)),
            );
            let issued = service.issue(&account).await.expect("issue");
            let plain = issued.plaintext.0.clone();
            assert!(auth(&service, &plain).await == Some((account.clone(), issued.key.clone())));
            let loaded = service.keys.get(&issued.key).await.expect("get");
            assert_eq!(
                (loaded.created_at, loaded.status),
                (UnixMillis(42), KeyStatus::Active)
            );
            assert!(
                !format!("{loaded:?}{}", dump_rows(&service.keys).await).contains(&plain),
                "plaintext stored"
            );
            let mut wrong = plain.as_bytes().to_vec();
            let last = wrong.len() - 1;
            wrong[last] = if wrong[last] == b'a' { b'b' } else { b'a' };
            let wrong = String::from_utf8(wrong).expect("utf8");
            for sample in [
                wrong,
                "not-a-key".to_owned(),
                format!("{}.{}", "e".repeat(32), "f".repeat(64)),
                "g".repeat(97),
            ] {
                assert_eq!(auth(&service, &sample).await, None);
            }
            let missing = KeyId("missing".to_owned());
            for key in [&issued.key, &missing] {
                assert!(service.limit(key).await.expect("limit").is_none());
            }
            service.revoke(&issued.key).await.expect("revoke");
            assert_eq!(status(&service, &issued.key).await, Revoked);
            assert_eq!(auth(&service, &plain).await, None);
            stops(&service, &issued.key, &[Revoked, Disabled], AlreadyInactive).await;
            assert_eq!(status(&service, &issued.key).await, Revoked);
            let second = service.issue(&account).await.expect("second");
            let second_plain = second.plaintext.0.clone();
            assert!(
                auth(&service, &second_plain).await == Some((account.clone(), second.key.clone()))
            );
            assert_eq!(auth(&service, &plain).await, None);
            service.disable(&second.key).await.expect("disable");
            assert_eq!(status(&service, &second.key).await, Disabled);
            assert_eq!(auth(&service, &second_plain).await, None);
            stops(&service, &second.key, &[Disabled, Revoked], AlreadyInactive).await;
            assert_eq!(status(&service, &second.key).await, Disabled);
            stops(&service, &missing, &[Revoked, Disabled], UnknownKey).await;
            open.store(false, Ordering::Relaxed);
            assert!(must_reject(&service.issue(&account).await) == AccountUnavailable);
        });
    }

    #[test]
    fn issue_maps_accounts_error_to_storage_without_inserting_key() {
        runtime().block_on(async {
            let account = AccountId("acct".to_owned());
            let service = PostgresKeyService::new(
                migrated().await,
                FixedClock(UnixMillis(42)),
                FailingAccounts,
            );
            let result = service.issue(&account).await;
            assert!(matches!(
                result,
                Err(KeyLifecycleError::Storage(KeyServiceError::Accounts(
                    AccountsDown
                )))
            ));
            assert_eq!(
                service.keys.list_by_account(&account).await.expect("list"),
                vec![]
            );
        });
    }
}
