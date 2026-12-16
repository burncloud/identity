use identity::ports::CustomerTypes;
use kernel::model::{AccountId, CustomerType};

use crate::PostgresKeys;

/// 读写账户客户类型失败。读失败或读到无法识别的值时都返回错误，不回退到 `CustomerType::Stable`。
#[derive(Debug, thiserror::Error)]
pub enum CustomerTypeError {
    /// 待读写的客户类型无法识别。
    #[error("客户类型无法识别")]
    Unknown,
    /// 底层数据库执行错误。
    #[error("数据库错误")]
    Database(#[source] Box<sqlx::Error>),
}

impl PostgresKeys {
    /// 设置账户的客户类型，已有设置时覆盖。不检查账户是否已开户。没设置过的账户，`CustomerTypes::customer_type` 读出 `CustomerType::Stable`；读失败或读到无法识别的值时返回错误，不回退到 `Stable`。
    ///
    /// # Errors
    ///
    /// 不支持的客户类型返回 [`CustomerTypeError::Unknown`]，不执行写入。数据库失败时返回 [`CustomerTypeError::Database`]。
    pub async fn set_customer_type(
        &self,
        account: &AccountId,
        customer: CustomerType,
    ) -> Result<(), CustomerTypeError> {
        sqlx::query(
            "INSERT INTO customer_types (account, customer_type) VALUES ($1, $2) ON CONFLICT (account) DO UPDATE SET customer_type = EXCLUDED.customer_type",
        )
        .bind(account.0.as_str())
        .bind(customer_code(customer)?)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(database)
    }
}

impl CustomerTypes for PostgresKeys {
    type Error = CustomerTypeError;

    async fn customer_type(&self, account: &AccountId) -> Result<CustomerType, CustomerTypeError> {
        let value: Option<String> =
            sqlx::query_scalar("SELECT customer_type FROM customer_types WHERE account = $1")
                .bind(account.0.as_str())
                .fetch_optional(&self.pool)
                .await
                .map_err(database)?;
        value.map_or(Ok(CustomerType::Stable), |code| parse_customer(&code))
    }
}

const fn customer_code(customer: CustomerType) -> Result<&'static str, CustomerTypeError> {
    match customer {
        CustomerType::Cheapest => Ok("cheapest"),
        CustomerType::Stable => Ok("stable"),
        CustomerType::Quality => Ok("quality"),
        _ => Err(CustomerTypeError::Unknown),
    }
}

fn parse_customer(value: &str) -> Result<CustomerType, CustomerTypeError> {
    match value {
        "cheapest" => Ok(CustomerType::Cheapest),
        "stable" => Ok(CustomerType::Stable),
        "quality" => Ok(CustomerType::Quality),
        _ => Err(CustomerTypeError::Unknown),
    }
}

fn database(error: sqlx::Error) -> CustomerTypeError {
    CustomerTypeError::Database(Box::new(error))
}

#[cfg(test)]
mod tests {
    //! 并发写入测试的检出范围：
    //! - `concurrent_set_customer_type_keeps_single_valid_row_without_errors`（同时开火）：检出退化为普通 `INSERT` 或 `ON CONFLICT DO NOTHING` 的情况，不能稳定检出非原子的先查后写。
    //! - `set_customer_type_blocks_on_uncommitted_insert_and_overwrites_after_commit`（未提交事务持锁）：确定性检出退化为非原子的先查后写（先 `SELECT` 看不到未提交行，转走 `INSERT` 并在先写事务提交后撞上主键冲突 `23505`），同时也能检出普通 `INSERT` 与 `ON CONFLICT DO NOTHING`。
    use std::convert::Infallible;
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use identity::model::Principal;
    use identity::ports::{ApiKeys, CustomerTypes, KeyLifecycle};
    use kernel::model::{AccountId, CustomerType, KeyId, UnixMillis};
    use kernel::ports::Clock;
    use sqlx::migrate::{Migration, MigrationType, Migrator};
    use sqlx::SqlSafeStr;

    use super::{customer_code, parse_customer};
    use crate::{
        Accounts, CustomerTypeError, KeyRecord, KeyStatus, KeySummary, PostgresKeyService,
        PostgresKeys,
    };

    const TEST_TIMEOUT: Duration = Duration::from_secs(30);
    const LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
    const CONCURRENT_WRITERS: usize = 8;

    struct FixedClock(UnixMillis);

    impl Clock for FixedClock {
        fn now(&self) -> UnixMillis {
            self.0
        }
    }

    struct OpenAccounts;

    impl Accounts for OpenAccounts {
        type Error = Infallible;

        fn can_issue(
            &self,
            _account: &AccountId,
        ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send {
            std::future::ready(Ok(true))
        }
    }

    type TestService = PostgresKeyService<FixedClock, OpenAccounts>;

    struct GateState {
        remaining: usize,
        wakers: Vec<Waker>,
    }

    struct StartGate(Mutex<GateState>);

    impl StartGate {
        fn new(parties: usize) -> Self {
            Self(Mutex::new(GateState {
                remaining: parties,
                wakers: Vec::with_capacity(parties),
            }))
        }

        fn remaining(&self) -> usize {
            self.0.lock().expect("gate lock").remaining
        }

        async fn wait(&self) {
            let mut joined = false;
            std::future::poll_fn(|cx| {
                let mut state = self.0.lock().expect("gate lock");
                if !joined {
                    joined = true;
                    state.remaining = state.remaining.saturating_sub(1);
                    if state.remaining == 0 {
                        for waker in state.wakers.drain(..) {
                            waker.wake();
                        }
                        return Poll::Ready(());
                    }
                }
                if state.remaining == 0 {
                    Poll::Ready(())
                } else {
                    state.wakers.push(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await;
        }
    }

    struct SeededKeys {
        active_key: KeyId,
        active_plain: String,
        active_record: KeyRecord,
        revoked_key: KeyId,
        revoked_plain: String,
        revoked_record: KeyRecord,
        disabled_key: KeyId,
        disabled_plain: String,
        disabled_record: KeyRecord,
        list_a: Vec<KeySummary>,
        list_b: Vec<KeySummary>,
    }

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

    #[test]
    fn stored_customer_codes_are_exact_and_stable() {
        for (value, code) in [
            (CustomerType::Cheapest, "cheapest"),
            (CustomerType::Stable, "stable"),
            (CustomerType::Quality, "quality"),
        ] {
            assert_eq!(customer_code(value).expect("encode"), code);
            assert_eq!(parse_customer(code).expect("decode"), value);
        }
        for code in ["", "Stable", "stable ", "future"] {
            assert!(matches!(
                parse_customer(code),
                Err(CustomerTypeError::Unknown)
            ));
        }
    }

    #[test]
    fn unset_account_reads_stable_and_set_value_is_per_account() {
        runtime().block_on(async {
            let keys = migrated().await;
            assert_eq!(
                keys.customer_type(&account("a")).await.expect("read"),
                CustomerType::Stable
            );
            for customer in [
                CustomerType::Cheapest,
                CustomerType::Quality,
                CustomerType::Stable,
            ] {
                keys.set_customer_type(&account("a"), customer)
                    .await
                    .expect("set");
                assert_eq!(
                    keys.customer_type(&account("a")).await.expect("read"),
                    customer
                );
            }
            keys.set_customer_type(&account("b"), CustomerType::Quality)
                .await
                .expect("set");
            assert_eq!(
                keys.customer_type(&account("a")).await.expect("read"),
                CustomerType::Stable
            );
            assert_eq!(
                keys.customer_type(&account("b")).await.expect("read"),
                CustomerType::Quality
            );
            assert_eq!(
                keys.customer_type(&account("c")).await.expect("read"),
                CustomerType::Stable
            );
            let stored: Vec<String> = sqlx::query_scalar(
                "SELECT account || customer_type FROM customer_types ORDER BY account",
            )
            .fetch_all(&keys.pool)
            .await
            .expect("dump");
            assert_eq!(stored, ["astable", "bquality"]);
        });
    }

    #[test]
    fn unknown_value_and_database_failure_do_not_default() {
        runtime().block_on(async {
            let keys = migrated().await;
            sqlx::query("ALTER TABLE customer_types DROP CONSTRAINT customer_types_value_check")
                .execute(&keys.pool)
                .await
                .expect("drop check");
            sqlx::query("INSERT INTO customer_types (account, customer_type) VALUES ('a', 'fast')")
                .execute(&keys.pool)
                .await
                .expect("insert");
            assert!(matches!(
                keys.customer_type(&account("a")).await,
                Err(CustomerTypeError::Unknown)
            ));
            keys.pool.close().await;
            assert!(matches!(
                keys.customer_type(&account("b")).await,
                Err(CustomerTypeError::Database(_))
            ));
            assert!(matches!(
                keys.set_customer_type(&account("b"), CustomerType::Cheapest)
                    .await,
                Err(CustomerTypeError::Database(_))
            ));
        });
    }

    #[test]
    fn check_constraint_rejects_unknown_value() {
        runtime().block_on(async {
            let keys = migrated().await;
            let error = sqlx::query(
                "INSERT INTO customer_types (account, customer_type) VALUES ('a', 'fast')",
            )
            .execute(&keys.pool)
            .await
            .expect_err("check");
            assert_eq!(
                error
                    .as_database_error()
                    .and_then(|db| db.constraint().map(str::to_owned))
                    .as_deref(),
                Some("customer_types_value_check")
            );
        });
    }

    async fn applied_migrations(pool: &sqlx::PgPool) -> Vec<(i64, String, bool)> {
        sqlx::query_as(
            "SELECT version, description, success FROM _identity_sqlx_migrations ORDER BY version",
        )
        .fetch_all(pool)
        .await
        .expect("migrations")
    }

    async fn seed_0001_keys(
        keys: &PostgresKeys,
        service: &TestService,
        acct_a: &AccountId,
        acct_b: &AccountId,
    ) -> SeededKeys {
        let active = service.issue(acct_a).await.expect("issue active");
        let revoked = service.issue(acct_a).await.expect("issue revoked");
        let disabled = service.issue(acct_b).await.expect("issue disabled");
        service.revoke(&revoked.key).await.expect("revoke");
        service.disable(&disabled.key).await.expect("disable");

        let active_record = keys.get(&active.key).await.expect("get active");
        let revoked_record = keys.get(&revoked.key).await.expect("get revoked");
        let disabled_record = keys.get(&disabled.key).await.expect("get disabled");
        assert_eq!(active_record.status, KeyStatus::Active);
        assert_eq!(revoked_record.status, KeyStatus::Revoked);
        assert_eq!(disabled_record.status, KeyStatus::Disabled);

        let seeded = SeededKeys {
            active_key: active.key,
            active_plain: active.plaintext.0,
            active_record,
            revoked_key: revoked.key,
            revoked_plain: revoked.plaintext.0,
            revoked_record,
            disabled_key: disabled.key,
            disabled_plain: disabled.plaintext.0,
            disabled_record,
            list_a: keys.list_by_account(acct_a).await.expect("list a"),
            list_b: keys.list_by_account(acct_b).await.expect("list b"),
        };
        assert_0001_keys_intact(keys, service, acct_a, acct_b, &seeded).await;
        seeded
    }

    async fn assert_0001_keys_intact(
        keys: &PostgresKeys,
        service: &TestService,
        acct_a: &AccountId,
        acct_b: &AccountId,
        seeded: &SeededKeys,
    ) {
        assert_eq!(
            keys.get(&seeded.active_key).await.expect("get active"),
            seeded.active_record
        );
        assert_eq!(
            keys.get(&seeded.revoked_key).await.expect("get revoked"),
            seeded.revoked_record
        );
        assert_eq!(
            keys.get(&seeded.disabled_key).await.expect("get disabled"),
            seeded.disabled_record
        );
        assert_eq!(
            keys.list_by_account(acct_a).await.expect("list a"),
            seeded.list_a
        );
        assert_eq!(
            keys.list_by_account(acct_b).await.expect("list b"),
            seeded.list_b
        );
        assert_eq!(
            service
                .authenticate(&seeded.active_plain)
                .await
                .expect("auth active"),
            Some(Principal::new(acct_a.clone(), seeded.active_key.clone()))
        );
        assert_eq!(
            service
                .authenticate(&seeded.revoked_plain)
                .await
                .expect("auth revoked"),
            None
        );
        assert_eq!(
            service
                .authenticate(&seeded.disabled_plain)
                .await
                .expect("auth disabled"),
            None
        );
    }

    fn assert_constraint(error: &sqlx::Error, expected: &str) {
        assert_eq!(
            error
                .as_database_error()
                .and_then(|db| db.constraint().map(str::to_owned))
                .as_deref(),
            Some(expected)
        );
    }

    fn assert_sqlstate(error: &sqlx::Error, expected: &str) {
        assert_eq!(
            error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some(expected)
        );
    }

    async fn assert_0002_schema_and_constraints(
        keys: &PostgresKeys,
        acct_a: &AccountId,
        acct_b: &AccountId,
    ) {
        let columns: Vec<(String, String)> = sqlx::query_as(
            "SELECT column_name::text, is_nullable::text FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'customer_types' ORDER BY column_name",
        )
        .fetch_all(&keys.pool)
        .await
        .expect("columns");
        assert_eq!(
            columns,
            vec![
                ("account".to_owned(), "NO".to_owned()),
                ("customer_type".to_owned(), "NO".to_owned()),
            ]
        );

        assert_eq!(
            keys.customer_type(acct_a).await.expect("default a"),
            CustomerType::Stable
        );
        assert_eq!(
            keys.customer_type(acct_b).await.expect("default b"),
            CustomerType::Stable
        );
        keys.set_customer_type(acct_a, CustomerType::Cheapest)
            .await
            .expect("set cheapest");
        keys.set_customer_type(acct_b, CustomerType::Quality)
            .await
            .expect("set quality");
        assert_eq!(
            keys.customer_type(acct_a).await.expect("read a"),
            CustomerType::Cheapest
        );
        assert_eq!(
            keys.customer_type(acct_b).await.expect("read b"),
            CustomerType::Quality
        );
        let raw_a: String =
            sqlx::query_scalar("SELECT customer_type FROM customer_types WHERE account = $1")
                .bind(acct_a.0.as_str())
                .fetch_one(&keys.pool)
                .await
                .expect("raw a");
        assert_eq!(raw_a, "cheapest");

        let bad_value = sqlx::query(
            "INSERT INTO customer_types (account, customer_type) VALUES ('bad', 'invalid')",
        )
        .execute(&keys.pool)
        .await
        .expect_err("value check");
        assert_constraint(&bad_value, "customer_types_value_check");

        let dup_account = sqlx::query(
            "INSERT INTO customer_types (account, customer_type) VALUES ($1, 'stable')",
        )
        .bind(acct_a.0.as_str())
        .execute(&keys.pool)
        .await
        .expect_err("pkey check");
        assert_constraint(&dup_account, "customer_types_pkey");

        let null_customer_type = sqlx::query(
            "INSERT INTO customer_types (account, customer_type) VALUES ('null-type', NULL)",
        )
        .execute(&keys.pool)
        .await
        .expect_err("not-null check");
        assert_sqlstate(&null_customer_type, "23502");
    }

    #[test]
    fn upgrades_from_0001_with_existing_keys_and_is_idempotent() {
        runtime().block_on(async {
            tokio::time::timeout(TEST_TIMEOUT, async {
                let pool = crate::testdb::schema_pool(&crate::testdb::database_url()).await;
                Migrator::with_migrations(vec![Migration::new(
                    1,
                    "api_keys".into(),
                    MigrationType::Simple,
                    include_str!("../migrations/0001_api_keys.sql").into_sql_str(),
                    false,
                )])
                .run(&pool)
                .await
                .expect("migrate 0001");

                let keys = PostgresKeys::new(pool.clone());
                let service = TestService::new(
                    PostgresKeys::new(pool.clone()),
                    FixedClock(UnixMillis::new(100)),
                    OpenAccounts,
                );
                let acct_a = account("acct-a");
                let acct_b = account("acct-b");

                let legacy_versions: Vec<(i64, String, bool)> = sqlx::query_as(
                    "SELECT version, description, success FROM _sqlx_migrations ORDER BY version",
                )
                .fetch_all(&pool)
                .await
                .expect("legacy migrations");
                assert_eq!(legacy_versions, vec![(1, "api_keys".to_owned(), true)]);
                let before_tables: Vec<String> = sqlx::query_scalar(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'customer_types'",
                )
                .fetch_all(&pool)
                .await
                .expect("before tables");
                assert_eq!(before_tables, Vec::<String>::new());
                assert!(matches!(
                    keys.customer_type(&acct_a).await,
                    Err(CustomerTypeError::Database(_))
                ));

                let seeded = seed_0001_keys(&keys, &service, &acct_a, &acct_b).await;

                keys.migrate().await.expect("upgrade 0001 to 0002");

                let expected_versions = vec![
                    (1, "api_keys".to_owned(), true),
                    (2, "customer_types".to_owned(), true),
                ];
                assert_eq!(applied_migrations(&pool).await, expected_versions);
                assert_0001_keys_intact(&keys, &service, &acct_a, &acct_b, &seeded).await;
                assert_0002_schema_and_constraints(&keys, &acct_a, &acct_b).await;

                keys.migrate().await.expect("repeat migrate");

                assert_eq!(applied_migrations(&pool).await, expected_versions);
                assert_eq!(
                    keys.customer_type(&acct_a).await.expect("read a repeat"),
                    CustomerType::Cheapest
                );
                assert_eq!(
                    keys.customer_type(&acct_b).await.expect("read b repeat"),
                    CustomerType::Quality
                );
                assert_0001_keys_intact(&keys, &service, &acct_a, &acct_b, &seeded).await;
            })
            .await
            .expect("upgrade test timed out");
        });
    }

    async fn run_concurrent_writes(
        pool: &sqlx::PgPool,
        target: &AccountId,
        writers: usize,
        candidates: &[CustomerType],
    ) {
        let gate = Arc::new(StartGate::new(writers));
        let mut handles = Vec::with_capacity(writers);
        for index in 0..writers {
            let writer_keys = PostgresKeys::new(pool.clone());
            let writer_account = target.clone();
            let writer_gate = Arc::clone(&gate);
            let value = candidates[index % candidates.len()];
            handles.push(tokio::spawn(async move {
                writer_gate.wait().await;
                writer_keys.set_customer_type(&writer_account, value).await
            }));
        }
        for handle in handles {
            handle
                .await
                .expect("writer task panicked")
                .expect("concurrent set_customer_type failed");
        }
    }

    async fn assert_single_valid_row(
        keys: &PostgresKeys,
        target: &AccountId,
        allowed: &[CustomerType],
    ) {
        let rows: Vec<String> =
            sqlx::query_scalar("SELECT customer_type FROM customer_types WHERE account = $1")
                .bind(target.0.as_str())
                .fetch_all(&keys.pool)
                .await
                .expect("fetch rows");
        assert_eq!(rows.len(), 1);
        let observed = keys.customer_type(target).await.expect("read final");
        assert!(allowed.contains(&observed));
        assert_eq!(
            rows[0],
            customer_code(observed).expect("known customer type")
        );
    }

    #[test]
    fn concurrent_set_customer_type_keeps_single_valid_row_without_errors() {
        runtime().block_on(async {
            tokio::time::timeout(TEST_TIMEOUT, async {
                let keys = migrated().await;
                let bystander = account("bystander");
                keys.set_customer_type(&bystander, CustomerType::Quality)
                    .await
                    .expect("seed bystander");

                let cold_candidates = [CustomerType::Cheapest, CustomerType::Quality];
                for round in 0..6_usize {
                    let target = account(&format!("cold-{round}"));
                    run_concurrent_writes(
                        &keys.pool,
                        &target,
                        CONCURRENT_WRITERS,
                        &cold_candidates,
                    )
                    .await;
                    assert_single_valid_row(&keys, &target, &cold_candidates).await;
                }

                let hot = account("hot");
                for (seed, candidates) in [
                    (
                        CustomerType::Stable,
                        [CustomerType::Cheapest, CustomerType::Quality],
                    ),
                    (
                        CustomerType::Quality,
                        [CustomerType::Stable, CustomerType::Cheapest],
                    ),
                ] {
                    for _ in 0..2_usize {
                        keys.set_customer_type(&hot, seed).await.expect("seed hot");
                        run_concurrent_writes(&keys.pool, &hot, CONCURRENT_WRITERS, &candidates)
                            .await;
                        assert_single_valid_row(&keys, &hot, &candidates).await;
                    }
                }

                assert_eq!(
                    keys.customer_type(&bystander)
                        .await
                        .expect("read bystander"),
                    CustomerType::Quality
                );
                let total_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM customer_types")
                    .fetch_one(&keys.pool)
                    .await
                    .expect("count all");
                assert_eq!(total_rows, 8);
            })
            .await
            .expect("concurrent test timed out");
        });
    }

    async fn wait_until_blocked_on_tx(
        pool: &sqlx::PgPool,
        blocker_pid: i32,
        writer: &mut tokio::task::JoinHandle<Result<(), CustomerTypeError>>,
    ) {
        loop {
            if writer.is_finished() {
                let outcome = writer.await.expect("writer task panicked");
                panic!("writer finished before uncommitted insert committed: {outcome:?}");
            }
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1
                    FROM pg_locks waiter
                    JOIN pg_locks holder
                      ON holder.locktype = waiter.locktype
                     AND holder.transactionid = waiter.transactionid
                    WHERE holder.pid = $1
                      AND holder.locktype = 'transactionid'
                      AND holder.granted
                      AND NOT waiter.granted
                      AND waiter.pid <> holder.pid
                )",
            )
            .bind(blocker_pid)
            .fetch_one(pool)
            .await
            .expect("query pg_locks");
            if blocked {
                return;
            }
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn set_customer_type_blocks_on_uncommitted_insert_and_overwrites_after_commit() {
        runtime().block_on(async {
            tokio::time::timeout(TEST_TIMEOUT, async {
                let keys = migrated().await;
                let target = account("uncommitted-race");

                let mut blocker_tx = keys.pool.begin().await.expect("begin blocker tx");
                let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut *blocker_tx)
                    .await
                    .expect("blocker pid");
                sqlx::query("INSERT INTO customer_types (account, customer_type) VALUES ($1, $2)")
                    .bind(target.0.as_str())
                    .bind("cheapest")
                    .execute(&mut *blocker_tx)
                    .await
                    .expect("uncommitted insert");

                let writer_keys = PostgresKeys::new(keys.pool.clone());
                let writer_target = target.clone();
                let mut writer = tokio::spawn(async move {
                    writer_keys
                        .set_customer_type(&writer_target, CustomerType::Quality)
                        .await
                });

                tokio::time::timeout(
                    LOCK_WAIT_TIMEOUT,
                    wait_until_blocked_on_tx(&keys.pool, blocker_pid, &mut writer),
                )
                .await
                .expect("timed out waiting for writer to block on uncommitted insert");

                assert!(!writer.is_finished());
                blocker_tx.commit().await.expect("commit blocker tx");

                tokio::time::timeout(LOCK_WAIT_TIMEOUT, writer)
                    .await
                    .expect("timed out waiting for writer after commit")
                    .expect("writer task panicked")
                    .expect("set_customer_type failed after uncommitted insert committed");

                assert_single_valid_row(&keys, &target, &[CustomerType::Quality]).await;
                let total_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM customer_types")
                    .fetch_one(&keys.pool)
                    .await
                    .expect("count all");
                assert_eq!(total_rows, 1);
            })
            .await
            .expect("uncommitted insert race test timed out");
        });
    }

    #[test]
    fn start_gate_holds_until_all_parties_arrive() {
        let sync_gate = StartGate::new(3);
        let mut cx = Context::from_waker(Waker::noop());
        let mut first = pin!(sync_gate.wait());
        let mut second = pin!(sync_gate.wait());
        let mut third = pin!(sync_gate.wait());
        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert!(second.as_mut().poll(&mut cx).is_pending());
        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert!(third.as_mut().poll(&mut cx).is_ready());
        assert!(first.as_mut().poll(&mut cx).is_ready());
        assert!(second.as_mut().poll(&mut cx).is_ready());

        runtime().block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let gate = Arc::new(StartGate::new(3));
                let released = Arc::new(AtomicUsize::new(0));
                let mut handles = Vec::with_capacity(2);
                for _ in 0..2_usize {
                    let task_gate = Arc::clone(&gate);
                    let task_released = Arc::clone(&released);
                    handles.push(tokio::spawn(async move {
                        task_gate.wait().await;
                        task_released.fetch_add(1, Ordering::SeqCst);
                    }));
                }
                while gate.remaining() > 1 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(released.load(Ordering::SeqCst), 0);
                gate.wait().await;
                for handle in handles {
                    handle.await.expect("gate waiter");
                }
                assert_eq!(released.load(Ordering::SeqCst), 2);
            })
            .await
            .expect("start gate timed out");
        });
    }
}
