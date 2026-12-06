//! API key 的 Postgres 存储：只存哈希和展示用前缀，并发 key、校验、吊销、禁用；另存账户的客户类型。

mod clock;
mod customer;
mod error;
mod material;
mod service;
mod store;
#[cfg(test)]
mod testdb;

pub use clock::SystemClock;
pub use customer::CustomerTypeError;
pub use error::StoreError;
pub use material::{
    generate_key, hash_plaintext, key_hashes_equal, plaintext_key_id, GenerateError, GeneratedKey,
};
pub use service::{Accounts, KeyServiceError, PostgresKeyService};
pub use store::{KeyRecord, KeyStatus, KeySummary, PostgresKeys};
