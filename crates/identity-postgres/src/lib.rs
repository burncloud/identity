//! API key 的 Postgres 存储：只存哈希和展示用前缀。

mod error;
mod material;
mod store;
#[cfg(test)]
mod testdb;

pub use error::StoreError;
pub use material::{
    generate_key, hash_plaintext, key_hashes_equal, plaintext_key_id, GenerateError, GeneratedKey,
};
pub use store::{KeyRecord, KeyStatus, PostgresKeys};
