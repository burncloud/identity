/// 读写密钥表失败。
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("没有这个 KeyId")]
    NotFound,
    #[error("密钥已停用")]
    AlreadyInactive,
    #[error("KeyId 已存在")]
    DuplicateKey,
    #[error("哈希已存在")]
    DuplicateHash,
    #[error("状态无法识别")]
    UnknownStatus,
    #[error("创建时间超出数据库能存的范围")]
    ClockOutOfRange,
    #[error("数据库错误")]
    Database(#[source] Box<sqlx::Error>),
    #[error("迁移失败")]
    Migrate(#[source] Box<sqlx::migrate::MigrateError>),
}
