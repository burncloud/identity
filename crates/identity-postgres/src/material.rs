use identity::model::{KeyHash, KeyPlaintext, KeyPrefix, StoredKey};
use kernel::model::KeyId;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// 生成密钥材料失败。
#[derive(Debug, thiserror::Error)]
pub enum GenerateError {
    /// 读取操作系统 CSPRNG 随机数失败。
    #[error("读取系统随机数失败")]
    Random(#[source] getrandom::Error),
}

/// 新生成的一把 key。
///
/// `stored.key` 是 16 字节操作系统 CSPRNG 的小写十六进制，长度 32。
/// 密钥正文是 32 字节操作系统 CSPRNG 的小写十六进制，长度 64。
/// `plaintext` 是 `{key_id}.{secret}`，中间一个点，长度 97。完整明文只放在这个字段里。
/// `stored.hash` 是这份明文 `UTF-8` 字节的 `SHA-256`，小写十六进制，长度 64。
/// `stored.prefix` 是 `KeyId` 的前 8 个字符，只用于展示，不参与校验。
#[derive(Clone)]
pub struct GeneratedKey {
    /// 落库用的密钥元数据（含 `KeyId`、前缀与哈希，不含明文）。
    pub stored: StoredKey,
    /// 完整密钥明文，仅在签发时返回一次。
    pub plaintext: KeyPlaintext,
}

impl core::fmt::Debug for GeneratedKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("GeneratedKey")
            .field("stored", &self.stored)
            .field("plaintext", &"***")
            .finish()
    }
}

/// 用操作系统 CSPRNG 生成一把 key 的材料。
///
/// # Errors
///
/// 读取系统随机数失败时返回 [`GenerateError::Random`]。
pub fn generate_key() -> Result<GeneratedKey, GenerateError> {
    let key_id = encode_hex(&random_bytes::<16>()?);
    let secret = encode_hex(&random_bytes::<32>()?);
    let plaintext = format!("{key_id}.{secret}");
    let prefix = key_id[..8].to_owned();
    let hash = hash_plaintext(&plaintext);
    Ok(GeneratedKey {
        stored: StoredKey {
            key: KeyId(key_id),
            hash,
            prefix: KeyPrefix(prefix),
        },
        plaintext: KeyPlaintext(plaintext),
    })
}

/// 对完整明文的 `UTF-8` 字节计算 `SHA-256`，返回小写十六进制，长度 64。
///
/// 比较哈希用 [`key_hashes_equal`]。它通过 `subtle` 做常量时间比较。
#[must_use]
pub fn hash_plaintext(plaintext: &str) -> KeyHash {
    KeyHash(encode_hex(&Sha256::digest(plaintext.as_bytes())))
}

/// 常量时间比较两个密钥哈希。
///
/// 使用 `subtle::ConstantTimeEq`。长度不同时结果为不相等。
#[must_use]
pub fn key_hashes_equal(left: &KeyHash, right: &KeyHash) -> bool {
    bool::from(left.0.as_bytes().ct_eq(right.0.as_bytes()))
}

/// 从完整明文拆出 `KeyId`。
///
/// 只接受长度 97、第 33 个字符是 `.`、两侧都是小写十六进制的字符串：前 32 位是 `KeyId`，后 64 位是密钥正文。
#[must_use = "无法拆分时返回 None，调用方必须处理"]
pub fn plaintext_key_id(raw: &str) -> Option<KeyId> {
    let bytes = raw.as_bytes();
    if bytes.len() != 97 || bytes[32] != b'.' {
        return None;
    }
    if !is_lower_hex(&bytes[..32]) || !is_lower_hex(&bytes[33..]) {
        return None;
    }
    Some(KeyId(raw[..32].to_owned()))
}

fn random_bytes<const N: usize>() -> Result<[u8; N], GenerateError> {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes).map_err(GenerateError::Random)?;
    Ok(bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn is_lower_hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::{generate_key, hash_plaintext, is_lower_hex, key_hashes_equal, plaintext_key_id};
    use identity::model::KeyHash;

    fn fake(id_byte: u8, secret_byte: u8, id_len: usize, secret_len: usize) -> String {
        format!(
            "{}.{}",
            String::from(char::from(id_byte)).repeat(id_len),
            String::from(char::from(secret_byte)).repeat(secret_len)
        )
    }

    #[test]
    fn generated_material_matches_the_format() {
        let generated = generate_key().expect("generate");
        let plain = &generated.plaintext.0;
        let id = &generated.stored.key.0;
        assert_eq!(plain.len(), 97);
        assert_eq!(id.len(), 32);
        assert_eq!(&plain[..32], id.as_str());
        assert_eq!(plain.as_bytes()[32], b'.');
        assert!(is_lower_hex(id.as_bytes()));
        assert!(is_lower_hex(&plain.as_bytes()[33..]));
        assert_eq!(plaintext_key_id(plain).expect("parse").0, *id);
        assert_eq!(generated.stored.prefix.0, id[..8]);
        assert_eq!(generated.stored.hash.0.len(), 64);
        assert!(is_lower_hex(generated.stored.hash.0.as_bytes()));
        assert!(key_hashes_equal(
            &generated.stored.hash,
            &hash_plaintext(plain)
        ));
        let rendered = format!("{generated:?}");
        assert!(!rendered.contains(plain));
    }

    #[test]
    fn hash_is_stable_sha256_and_compare_is_constant_time() {
        let sample = fake(b'a', b'b', 32, 64);
        let hashed = hash_plaintext(&sample);
        let expected =
            KeyHash("974c1c665d6a26f80a933ea30df9e81d03ae6449d1eb6cd72fa658f251515373".to_owned());
        assert!(key_hashes_equal(&hashed, &hash_plaintext(&sample)));
        assert!(key_hashes_equal(&hashed, &expected));
        assert!(!key_hashes_equal(
            &hashed,
            &hash_plaintext(&fake(b'a', b'c', 32, 64))
        ));
        assert!(!key_hashes_equal(&hashed, &KeyHash("ab".to_owned())));
        assert!(plaintext_key_id(&sample).is_some());
        for sample in [
            String::new(),
            "short".to_owned(),
            "a".repeat(97),
            fake(b'A', b'b', 32, 64),
            fake(b'a', b'B', 32, 64),
            fake(b'a', b'b', 31, 64),
            fake(b'a', b'b', 32, 63),
            format!("{}{}", "a".repeat(32), "b".repeat(65)),
        ] {
            assert!(plaintext_key_id(&sample).is_none());
        }
    }
}
