use identity::ports::CustomerTypes;
use kernel::model::{AccountId, CustomerType};

use crate::PostgresKeys;

/// 读写账户客户类型失败。读失败或读到无法识别的值时都返回错误，不回退到 `CustomerType::Stable`。
#[derive(Debug, thiserror::Error)]
pub enum CustomerTypeError {
    #[error("客户类型无法识别")]
    Unknown,
    #[error("数据库错误")]
    Database(#[source] Box<sqlx::Error>),
}

impl PostgresKeys {
    /// 设置账户的客户类型，已有设置时覆盖。不检查账户是否已开户。没设置过的账户，`CustomerTypes::customer_type` 读出 `CustomerType::Stable`；读失败或读到无法识别的值时返回错误，不回退到 `Stable`。
    ///
    /// # Errors
    ///
    /// 数据库失败时返回 [`CustomerTypeError::Database`]。
    pub async fn set_customer_type(
        &self,
        account: &AccountId,
        customer: CustomerType,
    ) -> Result<(), CustomerTypeError> {
        sqlx::query(
            "INSERT INTO customer_types (account, customer_type) VALUES ($1, $2) ON CONFLICT (account) DO UPDATE SET customer_type = EXCLUDED.customer_type",
        )
        .bind(account.0.as_str())
        .bind(customer_code(customer))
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

const fn customer_code(customer: CustomerType) -> &'static str {
    match customer {
        CustomerType::Cheapest => "cheapest",
        CustomerType::Stable => "stable",
        CustomerType::Quality => "quality",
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
    use identity::ports::CustomerTypes;
    use kernel::model::{AccountId, CustomerType};

    use crate::{CustomerTypeError, PostgresKeys};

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
        AccountId(name.to_owned())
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
}
