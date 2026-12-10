/// 读写密钥表失败。
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// 密钥表里没有对应的 `KeyId` 记录。
    #[error("没有这个 KeyId")]
    NotFound,
    /// 目标密钥已处于吊销或禁用状态，不能再次停用。
    #[error("密钥已停用")]
    AlreadyInactive,
    /// 写入的 `KeyId` 已存在。
    #[error("KeyId 已存在")]
    DuplicateKey,
    /// 写入的密钥哈希已存在。
    #[error("哈希已存在")]
    DuplicateHash,
    /// 表中读出的密钥状态无法识别。
    #[error("状态无法识别")]
    UnknownStatus,
    /// 创建时间超出数据库 `BIGINT` 可存范围。
    #[error("创建时间超出数据库能存的范围")]
    ClockOutOfRange,
    /// 底层数据库执行错误。
    #[error("数据库错误")]
    Database(#[source] Box<sqlx::Error>),
    /// 数据库迁移执行失败。
    #[error("迁移失败")]
    Migrate(#[source] Box<sqlx::migrate::MigrateError>),
}
