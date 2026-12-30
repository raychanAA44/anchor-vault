//! 独立 KeePass `.kdbx` 3.1 / 4.x 离线解密与 XML 解析模块。
//!
//! 严格零外联、零明文落盘：所有主密钥、派生密钥、解密载荷与受保护字段在
//! `Zeroizing` 容器内处理，错误信息绝不包含口令或密钥明文。

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use flate2::read::GzDecoder;
use hmac::{Hmac, Mac};
use quick_xml::events::Event;
use quick_xml::Reader;
use salsa20::Salsa20;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::ipc::{ImportSourceFormat, IpcError};

use super::parsers::{
    derive_platform_name, json_suggested_mappings, sample_rows_from_records, JSON_COLUMNS,
};
use super::{
    valid_totp_secret, ImportRecord, ImportRecordKind, ParsedImport, ParsedRecord,
};

const SIGNATURE_1: u32 = 0x9AA2_D903;
const SIGNATURE_2: u32 = 0xB54B_FB67;
const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

const AES256_UUID: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const CHACHA20_UUID: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];
const KDF_AES_KDBX3_UUID: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
const KDF_AES_KDBX4_UUID: [u8; 16] = [
    0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82, 0x38,
];
const KDF_ARGON2D_UUID: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const KDF_ARGON2ID_UUID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];
const SALSA20_IV: [u8; 8] = [0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a];

fn invalid(message: impl Into<String>) -> IpcError {
    IpcError::validation_failed(message)
}

fn bad_credentials() -> IpcError {
    invalid("KeePass 数据库解密失败：口令或密钥文件不正确（或文件已损坏）")
}

/// 判断字节流是否以 KeePass KDBX 魔数开头。
pub fn is_kdbx_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == SIGNATURE_1
        && u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) == SIGNATURE_2
}

struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], IpcError> {
        if len > self.remaining() {
            return Err(invalid("KDBX 文件被截断或结构非法"));
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.data[start..start + len])
    }

    fn u8(&mut self) -> Result<u8, IpcError> {
        Ok(self.take(1)?[0])
    }

    fn u16_le(&mut self) -> Result<u16, IpcError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32_le(&mut self) -> Result<u32, IpcError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i32_le(&mut self) -> Result<i32, IpcError> {
        let bytes = self.take(4)?;
        Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

}

// ---------------------------------------------------------------------------
// FIPS-197 AES-256（无外部依赖，单块 ECB + CBC + PKCS#7）
// ---------------------------------------------------------------------------

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn inverse_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut index = 0usize;
    while index < 256 {
        inv[AES_SBOX[index] as usize] = index as u8;
        index += 1;
    }
    inv
}

fn xtime(value: u8) -> u8 {
    let shifted = value << 1;
    if value & 0x80 != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    let mut steps = 0;
    while steps < 8 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = xtime(a);
        b >>= 1;
        steps += 1;
    }
    product
}

fn aes256_expand_key(key: &[u8; 32]) -> [u8; 240] {
    let mut round_keys = [0u8; 240];
    round_keys[..32].copy_from_slice(key);
    let mut generated = 32usize;
    let mut rcon = 1u8;
    while generated < 240 {
        let mut temp = [
            round_keys[generated - 4],
            round_keys[generated - 3],
            round_keys[generated - 2],
            round_keys[generated - 1],
        ];
        if generated % 32 == 0 {
            temp = [temp[1], temp[2], temp[3], temp[0]];
            for byte in &mut temp {
                *byte = AES_SBOX[*byte as usize];
            }
            temp[0] ^= rcon;
            rcon = xtime(rcon);
        } else if generated % 32 == 16 {
            for byte in &mut temp {
                *byte = AES_SBOX[*byte as usize];
            }
        }
        for offset in 0..4 {
            round_keys[generated] = round_keys[generated - 32] ^ temp[offset];
            generated += 1;
        }
    }
    round_keys
}

fn add_round_key(state: &mut [u8; 16], round_keys: &[u8; 240], round: usize) {
    let offset = round * 16;
    let mut index = 0usize;
    while index < 16 {
        state[index] ^= round_keys[offset + index];
        index += 1;
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = AES_SBOX[*byte as usize];
    }
}

fn inv_sub_bytes(state: &mut [u8; 16], inv_sbox: &[u8; 256]) {
    for byte in state.iter_mut() {
        *byte = inv_sbox[*byte as usize];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let temp = state[1];
    state[1] = state[5];
    state[5] = state[9];
    state[9] = state[13];
    state[13] = temp;
    state.swap(2, 10);
    state.swap(6, 14);
    let temp = state[3];
    state[3] = state[15];
    state[15] = state[11];
    state[11] = state[7];
    state[7] = temp;
}

fn inv_shift_rows(state: &mut [u8; 16]) {
    let temp = state[13];
    state[13] = state[9];
    state[9] = state[5];
    state[5] = state[1];
    state[1] = temp;
    state.swap(2, 10);
    state.swap(6, 14);
    let temp = state[3];
    state[3] = state[7];
    state[7] = state[11];
    state[11] = state[15];
    state[15] = temp;
}

fn mix_columns(state: &mut [u8; 16]) {
    for column in state.chunks_exact_mut(4) {
        let a0 = column[0];
        let a1 = column[1];
        let a2 = column[2];
        let a3 = column[3];
        let total = a0 ^ a1 ^ a2 ^ a3;
        column[0] ^= total ^ xtime(a0 ^ a1);
        column[1] ^= total ^ xtime(a1 ^ a2);
        column[2] ^= total ^ xtime(a2 ^ a3);
        column[3] ^= total ^ xtime(a3 ^ a0);
    }
}

fn inv_mix_columns(state: &mut [u8; 16]) {
    for column in state.chunks_exact_mut(4) {
        let a = [column[0], column[1], column[2], column[3]];
        for index in 0..4 {
            column[index] = gf_mul(a[index], 0x0e)
                ^ gf_mul(a[(index + 1) % 4], 0x0b)
                ^ gf_mul(a[(index + 2) % 4], 0x0d)
                ^ gf_mul(a[(index + 3) % 4], 0x09);
        }
    }
}

fn aes256_encrypt_block(round_keys: &[u8; 240], block: &mut [u8; 16]) {
    add_round_key(block, round_keys, 0);
    for round in 1..=13 {
        sub_bytes(block);
        shift_rows(block);
        mix_columns(block);
        add_round_key(block, round_keys, round);
    }
    sub_bytes(block);
    shift_rows(block);
    add_round_key(block, round_keys, 14);
}

fn aes256_decrypt_block(
    round_keys: &[u8; 240],
    inv_sbox: &[u8; 256],
    block: &mut [u8; 16],
) {
    add_round_key(block, round_keys, 14);
    for round in (1..=13).rev() {
        inv_shift_rows(block);
        inv_sub_bytes(block, inv_sbox);
        add_round_key(block, round_keys, round);
        inv_mix_columns(block);
    }
    inv_shift_rows(block);
    inv_sub_bytes(block, inv_sbox);
    add_round_key(block, round_keys, 0);
}

fn aes256_cbc_decrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(bad_credentials());
    }
    let round_keys = aes256_expand_key(key);
    let inv_sbox = inverse_sbox();
    let mut previous = *iv;
    let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    for chunk in ciphertext.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        let cipher_block = block;
        aes256_decrypt_block(&round_keys, &inv_sbox, &mut block);
        for index in 0..16 {
            block[index] ^= previous[index];
        }
        out.extend_from_slice(&block);
        previous = cipher_block;
    }
    let pad = *out.last().unwrap_or(&0) as usize;
    if pad == 0 || pad > 16 || pad > out.len() {
        return Err(bad_credentials());
    }
    let start = out.len() - pad;
    if out[start..].iter().any(|byte| *byte as usize != pad) {
        return Err(bad_credentials());
    }
    out.truncate(start);
    Ok(out)
}

#[cfg(test)]
fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    let round_keys = aes256_expand_key(key);
    let pad = 16 - (plaintext.len() % 16);
    let mut out = Zeroizing::new(Vec::with_capacity(plaintext.len() + pad));
    let mut previous = *iv;
    let mut index = 0usize;
    let total = plaintext.len() + pad;
    while index < total {
        let mut block = [0u8; 16];
        for offset in 0..16 {
            let position = index + offset;
            block[offset] = if position < plaintext.len() {
                plaintext[position]
            } else {
                pad as u8
            };
        }
        for offset in 0..16 {
            block[offset] ^= previous[offset];
        }
        aes256_encrypt_block(&round_keys, &mut block);
        out.extend_from_slice(&block);
        previous = block;
        index += 16;
    }
    out
}

// ---------------------------------------------------------------------------
// KDF / 密钥 / 块流
// ---------------------------------------------------------------------------

const MAX_KDBX_AES_ROUNDS: u64 = 10_000_000;
const MAX_KDBX_ARGON2_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_KDBX_ARGON2_ITERATIONS: u64 = 100;
const MAX_KDBX_ARGON2_PARALLELISM: u32 = 16;

fn validate_aes_kdf_rounds(rounds: u64) -> Result<(), IpcError> {
    if rounds == 0 || rounds > MAX_KDBX_AES_ROUNDS {
        return Err(invalid(format!(
            "KDBX AES-KDF 迭代轮数超出安全上限（1..={MAX_KDBX_AES_ROUNDS}）"
        )));
    }
    Ok(())
}

fn aes_kdf_transform(
    composite: &[u8; 32],
    seed: &[u8; 32],
    rounds: u64,
) -> Zeroizing<[u8; 32]> {
    let round_keys = aes256_expand_key(seed);
    let mut buffer = Zeroizing::new(*composite);
    let mut round = 0u64;
    while round < rounds {
        for chunk in buffer.chunks_exact_mut(16) {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            aes256_encrypt_block(&round_keys, &mut block);
            chunk.copy_from_slice(&block);
        }
        round += 1;
    }
    let digest = Sha256::digest(&buffer[..]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Zeroizing::new(out)
}

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn sha512_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], IpcError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|_| invalid("KDBX HMAC 初始化失败"))?;
    for part in parts {
        mac.update(part);
    }
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    Ok(out)
}

fn block_hmac_key(index: u64, hmac_key: &[u8; 64]) -> [u8; 64] {
    sha512_parts(&[&index.to_le_bytes(), hmac_key])
}

fn build_composite_key(
    passphrase: Option<&str>,
    key_file_path: Option<&str>,
) -> Result<Zeroizing<[u8; 32]>, IpcError> {
    let passphrase = passphrase.filter(|value| !value.is_empty());
    let key_file_path = key_file_path
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if passphrase.is_none() && key_file_path.is_none() {
        return Err(invalid("KeePass 数据库需要解密口令或密钥文件"));
    }
    let mut hasher = Sha256::new();
    if let Some(pwd) = passphrase {
        let digest = Sha256::digest(pwd.as_bytes());
        hasher.update(digest);
    }
    if let Some(path) = key_file_path {
        let key = load_key_file(Path::new(path))?;
        hasher.update(&key[..]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(Zeroizing::new(out))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_vec(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        out.push((high << 4) | low);
    }
    Some(out)
}

fn decode_hex_exact_32(bytes: &[u8]) -> Option<[u8; 32]> {
    let text = std::str::from_utf8(bytes).ok()?;
    let decoded = decode_hex_vec(text)?;
    if decoded.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Some(out)
}

fn load_key_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, IpcError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| invalid(format!("KeePass 密钥文件不可访问: {err}")))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid("KeePass 密钥文件必须是常规文件"));
    }
    if metadata.len() == 0 || metadata.len() > 16 * 1024 * 1024 {
        return Err(invalid("KeePass 密钥文件为空或超过大小上限"));
    }
    let bytes = Zeroizing::new(
        fs::read(path).map_err(|err| invalid(format!("读取 KeePass 密钥文件失败: {err}")))?,
    );
    if let Some(key) = parse_xml_key_file(&bytes)? {
        return Ok(key);
    }
    if bytes.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return Ok(Zeroizing::new(out));
    }
    if bytes.len() == 64 {
        if let Some(decoded) = decode_hex_exact_32(&bytes) {
            return Ok(Zeroizing::new(decoded));
        }
    }
    let digest = Sha256::digest(&bytes[..]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(Zeroizing::new(out))
}

fn parse_xml_key_file(bytes: &[u8]) -> Result<Option<Zeroizing<[u8; 32]>>, IpcError> {
    let text = match std::str::from_utf8(bytes) {
        Ok(value) => value.trim_start_matches('\u{feff}'),
        Err(_) => return Ok(None),
    };
    if !text.contains("<KeyFile") {
        return Ok(None);
    }
    let mut reader = Reader::from_reader(text.as_bytes());
    reader.trim_text(true);
    let mut buf = Vec::new();
    let mut in_version = false;
    let mut in_data = false;
    let mut version = String::new();
    let mut data_text = String::new();
    let mut hash_attr = String::new();
    loop {
        match reader
            .read_event_into(&mut buf)
            .map_err(|err| invalid(format!("KeePass 密钥文件 XML 解析失败: {err}")))?
        {
            Event::Start(ref event) => match event.name().as_ref() {
                b"Version" => in_version = true,
                b"Data" => {
                    in_data = true;
                    for attribute in event.attributes().with_checks(false) {
                        let attribute = attribute
                            .map_err(|_| invalid("KeePass 密钥文件 XML 属性非法"))?;
                        if attribute.key.as_ref() == b"Hash" {
                            hash_attr = String::from_utf8_lossy(attribute.value.as_ref()).to_string();
                        }
                    }
                }
                _ => {}
            },
            Event::Text(ref event) => {
                if in_version || in_data {
                    let value = event
                        .unescape()
                        .map_err(|_| invalid("KeePass 密钥文件 XML 文本非法"))?;
                    if in_version {
                        version.push_str(&value);
                    } else {
                        data_text.push_str(&value);
                    }
                }
            }
            Event::CData(ref event) => {
                let value = String::from_utf8_lossy(event.as_ref());
                if in_version {
                    version.push_str(&value);
                } else if in_data {
                    data_text.push_str(&value);
                }
            }
            Event::End(ref event) => match event.name().as_ref() {
                b"Version" => in_version = false,
                b"Data" => in_data = false,
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    let version = version.trim();
    if version.starts_with("1.0") {
        let compact: String = data_text.chars().filter(|ch| !ch.is_whitespace()).collect();
        let decoded = BASE64_STD
            .decode(compact.as_bytes())
            .map_err(|_| invalid("KeePass 密钥文件 XML v1 数据不是合法 Base64"))?;
        if decoded.len() < 32 {
            return Err(invalid("KeePass 密钥文件 XML v1 密钥长度不足"));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded[..32]);
        Ok(Some(Zeroizing::new(out)))
    } else if version.starts_with("2.0") {
        let compact: String = data_text.chars().filter(|ch| !ch.is_whitespace()).collect();
        let decoded = decode_hex_vec(&compact)
            .ok_or_else(|| invalid("KeePass 密钥文件 XML v2 数据不是合法十六进制"))?;
        if decoded.len() < 32 {
            return Err(invalid("KeePass 密钥文件 XML v2 密钥长度不足"));
        }
        if !hash_attr.trim().is_empty() {
            let expected = decode_hex_vec(hash_attr.trim())
                .ok_or_else(|| invalid("KeePass 密钥文件 XML v2 Hash 非法"))?;
            let digest = Sha256::digest(&decoded[..32]);
            if expected.len() != 4 || digest[..4] != expected[..] {
                return Err(invalid("KeePass 密钥文件校验和不匹配"));
            }
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded[..32]);
        Ok(Some(Zeroizing::new(out)))
    } else {
        Err(invalid("不支持的 KeePass 密钥文件 XML 版本"))
    }
}

// ---------------------------------------------------------------------------
// 内层保护流（Salsa20 / ChaCha20）
// ---------------------------------------------------------------------------

enum ProtectedStream {
    None,
    Salsa20(Box<Salsa20>),
    ChaCha20(Box<ChaCha20>),
}

impl ProtectedStream {
    fn from_headers(stream_id: u32, key: &[u8]) -> Result<Self, IpcError> {
        match stream_id {
            0 => Ok(Self::None),
            2 => {
                let key_hash = Sha256::digest(key);
                let cipher = Salsa20::new_from_slices(&key_hash[..], &SALSA20_IV)
                    .map_err(|_| invalid("KDBX 内层 Salsa20 流初始化失败"))?;
                Ok(Self::Salsa20(Box::new(cipher)))
            }
            3 => {
                let key_iv = Sha512::digest(key);
                let cipher = ChaCha20::new_from_slices(&key_iv[..32], &key_iv[32..44])
                    .map_err(|_| invalid("KDBX 内层 ChaCha20 流初始化失败"))?;
                Ok(Self::ChaCha20(Box::new(cipher)))
            }
            _ => Err(invalid("不支持的 KDBX 内层保护流算法")),
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::None => {}
            Self::Salsa20(cipher) => cipher.apply_keystream(data),
            Self::ChaCha20(cipher) => cipher.apply_keystream(data),
        }
    }
}

// ---------------------------------------------------------------------------
// 公共解析入口
// ---------------------------------------------------------------------------

/// 解析 `.kdbx` 文件并映射为标准 `ParsedImport`。
pub fn parse_file(
    path: &Path,
    passphrase: Option<&str>,
    key_file_path: Option<&str>,
) -> Result<ParsedImport, IpcError> {
    let bytes = Zeroizing::new(
        fs::read(path).map_err(|err| IpcError::storage(format!("读取 KeePass 文件失败: {err}")))?,
    );
    if bytes.len() < 12 || !is_kdbx_magic(&bytes) {
        return Err(invalid("不是合法的 KeePass .kdbx 文件（魔数不匹配）"));
    }
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let major = version >> 16;
    let (records, total_rows, warnings) = match major {
        3 => parse_kdbx3(&bytes, passphrase, key_file_path)?,
        4 => parse_kdbx4(&bytes, passphrase, key_file_path)?,
        _ => {
            return Err(invalid(format!(
                "不支持的 KeePass KDBX 版本（主版本 {major}）"
            )))
        }
    };
    let sample_records: Vec<ImportRecord> = records.iter().take(5).map(|r| r.record.clone()).collect();
    Ok(ParsedImport {
        format: ImportSourceFormat::KeepassKdbx,
        total_rows,
        columns: JSON_COLUMNS.iter().map(|value| value.to_string()).collect(),
        suggested_mappings: json_suggested_mappings(),
        sample_rows: sample_rows_from_records(&sample_records),
        records,
        failures: Vec::new(),
        warnings,
    })
}

fn parse_kdbx3(
    bytes: &[u8],
    passphrase: Option<&str>,
    key_file_path: Option<&str>,
) -> Result<(Vec<ParsedRecord>, u64, Vec<String>), IpcError> {
    let composite = build_composite_key(passphrase, key_file_path)?;
    let mut cursor = ByteCursor::new(&bytes[12..]);
    let mut cipher_uuid: Option<[u8; 16]> = None;
    let mut compression = 0u32;
    let mut master_seed: Option<Zeroizing<Vec<u8>>> = None;
    let mut transform_seed: Option<Zeroizing<Vec<u8>>> = None;
    let mut transform_rounds = 0u64;
    let mut iv: Option<Zeroizing<Vec<u8>>> = None;
    let mut protected_stream_key: Option<Zeroizing<Vec<u8>>> = None;
    let mut stream_start_bytes: Option<Zeroizing<Vec<u8>>> = None;
    let mut inner_stream_id = 0u32;
    let mut saw_end = false;
    loop {
        if cursor.remaining() == 0 {
            break;
        }
        let field_id = cursor.u8()?;
        let field_len = cursor.u16_le()? as usize;
        let field_data = cursor.take(field_len)?;
        match field_id {
            0x00 => {
                saw_end = true;
                break;
            }
            0x02 => {
                if field_data.len() != 16 {
                    return Err(invalid("KDBX 3 加密算法标识长度非法"));
                }
                let mut uuid = [0u8; 16];
                uuid.copy_from_slice(field_data);
                cipher_uuid = Some(uuid);
            }
            0x03 => {
                if field_data.len() != 4 {
                    return Err(invalid("KDBX 3 压缩标记长度非法"));
                }
                compression =
                    u32::from_le_bytes([field_data[0], field_data[1], field_data[2], field_data[3]]);
            }
            0x04 => master_seed = Some(Zeroizing::new(field_data.to_vec())),
            0x05 => transform_seed = Some(Zeroizing::new(field_data.to_vec())),
            0x06 => {
                if field_data.len() != 8 {
                    return Err(invalid("KDBX 3 变换轮数长度非法"));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(field_data);
                transform_rounds = u64::from_le_bytes(arr);
            }
            0x07 => iv = Some(Zeroizing::new(field_data.to_vec())),
            0x08 => protected_stream_key = Some(Zeroizing::new(field_data.to_vec())),
            0x09 => stream_start_bytes = Some(Zeroizing::new(field_data.to_vec())),
            0x0A => {
                if field_data.len() != 4 {
                    return Err(invalid("KDBX 3 内层流标识长度非法"));
                }
                inner_stream_id =
                    u32::from_le_bytes([field_data[0], field_data[1], field_data[2], field_data[3]]);
            }
            _ => {}
        }
    }
    if !saw_end {
        return Err(invalid("KDBX 3 文件头缺少结束标记"));
    }
    let cipher_uuid = cipher_uuid.ok_or_else(|| invalid("KDBX 3 缺少加密算法标识"))?;
    if cipher_uuid != AES256_UUID {
        return Err(invalid("不支持的 KDBX 3 外层加密算法"));
    }
    let master_seed = master_seed.ok_or_else(|| invalid("KDBX 3 缺少 MasterSeed"))?;
    let transform_seed = transform_seed.ok_or_else(|| invalid("KDBX 3 缺少 TransformSeed"))?;
    let iv = iv.ok_or_else(|| invalid("KDBX 3 缺少 EncryptionIV"))?;
    let protected_stream_key =
        protected_stream_key.ok_or_else(|| invalid("KDBX 3 缺少 ProtectedStreamKey"))?;
    let stream_start_bytes =
        stream_start_bytes.ok_or_else(|| invalid("KDBX 3 缺少 StreamStartBytes"))?;
    if master_seed.len() != 32 || transform_seed.len() != 32 || iv.len() != 16 {
        return Err(invalid("KDBX 3 文件头关键字段长度非法"));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&transform_seed);
    validate_aes_kdf_rounds(transform_rounds)?;
    let transformed = aes_kdf_transform(&composite, &seed, transform_rounds);
    let cipher_key = Zeroizing::new(sha256_parts(&[&master_seed[..], &transformed[..]]));
    let mut iv_arr = [0u8; 16];
    iv_arr.copy_from_slice(&iv);
    let header_end = 12 + cursor.pos;
    let payload = &bytes[header_end..];
    let plaintext = aes256_cbc_decrypt(&cipher_key, &iv_arr, payload)?;
    if plaintext.len() < 32 || &plaintext[..32] != stream_start_bytes.as_slice() {
        return Err(bad_credentials());
    }
    let hashed = read_hashed_block_stream(&plaintext[32..])?;
    let xml = if compression == 1 {
        gzip_decompress(&hashed)?
    } else {
        Zeroizing::new(hashed.to_vec())
    };
    let mut protected = ProtectedStream::from_headers(inner_stream_id, &protected_stream_key)?;
    parse_xml_records(&xml, &mut protected)
}

fn read_hashed_block_stream(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    let mut cursor = ByteCursor::new(data);
    let mut out = Zeroizing::new(Vec::new());
    let mut expected_index = 0u32;
    loop {
        let index = cursor.u32_le()?;
        let hash = cursor.take(32)?;
        let size = cursor.u32_le()? as usize;
        let block = cursor.take(size)?;
        if size == 0 {
            if hash.iter().any(|byte| *byte != 0) {
                return Err(invalid("KDBX 3 结束块哈希非法"));
            }
            break;
        }
        if index != expected_index {
            return Err(invalid("KDBX 3 数据块索引不连续"));
        }
        expected_index = expected_index.wrapping_add(1);
        let digest = Sha256::digest(block);
        if digest.as_slice() != hash {
            return Err(invalid("KDBX 3 数据块 SHA-256 校验失败"));
        }
        if out.len() + size > MAX_DECOMPRESSED_BYTES {
            return Err(invalid("KDBX 3 载荷超过大小上限"));
        }
        out.extend_from_slice(block);
    }
    Ok(out)
}

fn gzip_decompress(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    let mut decoder = GzDecoder::new(data);
    let mut out = Zeroizing::new(Vec::new());
    let mut buffer = [0u8; 8192];
    loop {
        let read = decoder
            .read(&mut buffer)
            .map_err(|_| invalid("KDBX GZip 解压失败（文件损坏）"))?;
        if read == 0 {
            break;
        }
        if out.len() + read > MAX_DECOMPRESSED_BYTES {
            return Err(invalid("KDBX 解压后数据超过大小上限"));
        }
        out.extend_from_slice(&buffer[..read]);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum VariantValue {
    U32(u32),
    U64(u64),
    Bool(bool),
    I32(i32),
    I64(i64),
    Str(String),
    Bytes(Vec<u8>),
}

fn parse_variant_map(data: &[u8]) -> Result<BTreeMap<String, VariantValue>, IpcError> {
    let mut cursor = ByteCursor::new(data);
    let version = cursor.u16_le()?;
    if version != 0x0100 {
        return Err(invalid("不支持的 KDBX 4 KDF 参数版本"));
    }
    let mut map = BTreeMap::new();
    loop {
        let kind = cursor.u8()?;
        if kind == 0 {
            break;
        }
        let name_len = cursor.u32_le()? as usize;
        let name_bytes = cursor.take(name_len)?;
        let name = String::from_utf8(name_bytes.to_vec())
            .map_err(|_| invalid("KDBX 4 KDF 参数名称不是 UTF-8"))?;
        let value_len = cursor.u32_le()? as usize;
        let value = cursor.take(value_len)?;
        let parsed = match kind {
            0x04 => {
                if value.len() != 4 {
                    return Err(invalid("KDBX 4 KDF UInt32 参数长度非法"));
                }
                VariantValue::U32(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
            }
            0x05 => {
                if value.len() != 8 {
                    return Err(invalid("KDBX 4 KDF UInt64 参数长度非法"));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(value);
                VariantValue::U64(u64::from_le_bytes(arr))
            }
            0x08 => {
                if value.len() != 1 {
                    return Err(invalid("KDBX 4 KDF Bool 参数长度非法"));
                }
                VariantValue::Bool(value[0] != 0)
            }
            0x0C => {
                if value.len() != 4 {
                    return Err(invalid("KDBX 4 KDF Int32 参数长度非法"));
                }
                VariantValue::I32(i32::from_le_bytes([value[0], value[1], value[2], value[3]]))
            }
            0x0D => {
                if value.len() != 8 {
                    return Err(invalid("KDBX 4 KDF Int64 参数长度非法"));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(value);
                VariantValue::I64(i64::from_le_bytes(arr))
            }
            0x18 => VariantValue::Str(
                String::from_utf8(value.to_vec())
                    .map_err(|_| invalid("KDBX 4 KDF 字符串参数不是 UTF-8"))?,
            ),
            0x42 => VariantValue::Bytes(value.to_vec()),
            _ => return Err(invalid("不支持的 KDBX 4 KDF 参数类型")),
        };
        map.insert(name, parsed);
    }
    Ok(map)
}

fn variant_u32(map: &BTreeMap<String, VariantValue>, key: &str) -> Result<u32, IpcError> {
    match map.get(key) {
        Some(VariantValue::U32(value)) => Ok(*value),
        Some(VariantValue::I32(value)) if *value >= 0 => Ok(*value as u32),
        Some(VariantValue::U64(value)) if *value <= u64::from(u32::MAX) => Ok(*value as u32),
        _ => Err(invalid(format!("KDBX 4 KDF 缺少或非法参数 {key}"))),
    }
}

fn variant_u64(map: &BTreeMap<String, VariantValue>, key: &str) -> Result<u64, IpcError> {
    match map.get(key) {
        Some(VariantValue::U64(value)) => Ok(*value),
        Some(VariantValue::U32(value)) => Ok(u64::from(*value)),
        Some(VariantValue::I64(value)) if *value >= 0 => Ok(*value as u64),
        _ => Err(invalid(format!("KDBX 4 KDF 缺少或非法参数 {key}"))),
    }
}

fn derive_kdbx4_kdf(
    kdf_params: &BTreeMap<String, VariantValue>,
    composite: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, IpcError> {
    let uuid = match kdf_params.get("$UUID") {
        Some(VariantValue::Bytes(bytes)) if bytes.len() == 16 => bytes.as_slice(),
        _ => return Err(invalid("KDBX 4 缺少 KDF UUID")),
    };
    if uuid == KDF_AES_KDBX3_UUID || uuid == KDF_AES_KDBX4_UUID {
        let seed = match kdf_params.get("S") {
            Some(VariantValue::Bytes(bytes)) if bytes.len() == 32 => bytes,
            _ => return Err(invalid("KDBX 4 AES-KDF 缺少或非法种子")),
        };
        let rounds = variant_u64(kdf_params, "R")?;
        validate_aes_kdf_rounds(rounds)?;
        let mut seed_arr = [0u8; 32];
        seed_arr.copy_from_slice(seed);
        Ok(aes_kdf_transform(composite, &seed_arr, rounds))
    } else if uuid == KDF_ARGON2D_UUID || uuid == KDF_ARGON2ID_UUID {
        let algorithm = if uuid == KDF_ARGON2D_UUID {
            Algorithm::Argon2d
        } else {
            Algorithm::Argon2id
        };
        let salt = match kdf_params.get("S") {
            Some(VariantValue::Bytes(bytes)) if !bytes.is_empty() => bytes,
            _ => return Err(invalid("KDBX 4 Argon2 缺少盐值")),
        };
        let parallelism = variant_u32(kdf_params, "P")?;
        let memory_bytes = variant_u64(kdf_params, "M")?;
        let iterations = variant_u64(kdf_params, "I")?;
        let version_value = variant_u32(kdf_params, "V")?;
        let version = match version_value {
            0x10 => Version::V0x10,
            0x13 => Version::V0x13,
            _ => return Err(invalid("不支持的 Argon2 版本")),
        };
        if parallelism == 0 || parallelism > MAX_KDBX_ARGON2_PARALLELISM {
            return Err(invalid(format!(
                "KDBX 4 Argon2 并行度超出安全上限（1..={MAX_KDBX_ARGON2_PARALLELISM}）"
            )));
        }
        if memory_bytes < 1024
            || memory_bytes % 1024 != 0
            || memory_bytes > MAX_KDBX_ARGON2_MEMORY_BYTES
        {
            return Err(invalid("KDBX 4 Argon2 内存参数非法或超出 512 MiB 安全上限"));
        }
        if iterations == 0 || iterations > MAX_KDBX_ARGON2_ITERATIONS {
            return Err(invalid(format!(
                "KDBX 4 Argon2 迭代次数超出安全上限（1..={MAX_KDBX_ARGON2_ITERATIONS}）"
            )));
        }
        let memory_kib = u32::try_from(memory_bytes / 1024)
            .map_err(|_| invalid("KDBX 4 Argon2 内存参数过大"))?;
        let iterations_u32 =
            u32::try_from(iterations).map_err(|_| invalid("KDBX 4 Argon2 迭代参数过大"))?;
        if let Some(VariantValue::Bytes(assoc)) = kdf_params.get("A") {
            if !assoc.is_empty() {
                return Err(invalid("不支持带关联数据的 Argon2 KDBX 参数"));
            }
        }
        let argon_params = Params::new(memory_kib, iterations_u32, parallelism, Some(32))
            .map_err(|_| invalid("KDBX 4 Argon2 参数非法"))?;
        let argon = match kdf_params.get("K") {
            Some(VariantValue::Bytes(secret)) if !secret.is_empty() => {
                Argon2::new_with_secret(secret, algorithm, version, argon_params)
                    .map_err(|_| invalid("KDBX 4 Argon2 密钥参数非法"))?
            }
            _ => Argon2::new(algorithm, version, argon_params),
        };
        let mut out = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(composite, salt, &mut out[..])
            .map_err(|_| invalid("KDBX 4 Argon2 密钥派生失败"))?;
        Ok(out)
    } else {
        Err(invalid("不支持的 KDBX 4 密钥派生函数"))
    }
}

fn parse_kdbx4(
    bytes: &[u8],
    passphrase: Option<&str>,
    key_file_path: Option<&str>,
) -> Result<(Vec<ParsedRecord>, u64, Vec<String>), IpcError> {
    let composite = build_composite_key(passphrase, key_file_path)?;
    let mut cursor = ByteCursor::new(&bytes[12..]);
    let mut cipher_uuid: Option<[u8; 16]> = None;
    let mut compression = 0u32;
    let mut master_seed: Option<Zeroizing<Vec<u8>>> = None;
    let mut iv: Option<Zeroizing<Vec<u8>>> = None;
    let mut kdf_map: Option<BTreeMap<String, VariantValue>> = None;
    let mut saw_end = false;
    loop {
        if cursor.remaining() == 0 {
            break;
        }
        let field_id = cursor.u8()?;
        let field_len = cursor.u32_le()? as usize;
        let field_data = cursor.take(field_len)?;
        match field_id {
            0x00 => {
                saw_end = true;
                break;
            }
            0x02 => {
                if field_data.len() != 16 {
                    return Err(invalid("KDBX 4 加密算法标识长度非法"));
                }
                let mut uuid = [0u8; 16];
                uuid.copy_from_slice(field_data);
                cipher_uuid = Some(uuid);
            }
            0x03 => {
                if field_data.len() != 4 {
                    return Err(invalid("KDBX 4 压缩标记长度非法"));
                }
                compression =
                    u32::from_le_bytes([field_data[0], field_data[1], field_data[2], field_data[3]]);
            }
            0x04 => master_seed = Some(Zeroizing::new(field_data.to_vec())),
            0x07 => iv = Some(Zeroizing::new(field_data.to_vec())),
            0x0B => kdf_map = Some(parse_variant_map(field_data)?),
            _ => {}
        }
    }
    if !saw_end {
        return Err(invalid("KDBX 4 文件头缺少结束标记"));
    }
    let header_end = 12 + cursor.pos;
    let header_bytes = &bytes[..header_end];
    if bytes.len() < header_end + 64 {
        return Err(invalid("KDBX 4 文件头校验区被截断"));
    }
    let stored_header_hash = &bytes[header_end..header_end + 32];
    let stored_header_hmac = &bytes[header_end + 32..header_end + 64];
    let computed_header_hash = Sha256::digest(header_bytes);
    if computed_header_hash.as_slice() != stored_header_hash {
        return Err(invalid("KDBX 4 文件头 SHA-256 校验失败"));
    }
    let cipher_uuid = cipher_uuid.ok_or_else(|| invalid("KDBX 4 缺少加密算法标识"))?;
    if cipher_uuid != AES256_UUID && cipher_uuid != CHACHA20_UUID {
        return Err(invalid("不支持的 KDBX 4 外层加密算法"));
    }
    let master_seed = master_seed.ok_or_else(|| invalid("KDBX 4 缺少 MasterSeed"))?;
    let iv = iv.ok_or_else(|| invalid("KDBX 4 缺少 EncryptionIV"))?;
    let kdf_map = kdf_map.ok_or_else(|| invalid("KDBX 4 缺少 KdfParameters"))?;
    if master_seed.len() != 32 {
        return Err(invalid("KDBX 4 MasterSeed 长度非法"));
    }
    let transformed = derive_kdbx4_kdf(&kdf_map, &composite)?;
    let cipher_key = Zeroizing::new(sha256_parts(&[&master_seed[..], &transformed[..]]));
    let hmac_key = Zeroizing::new(sha512_parts(&[
        &master_seed[..],
        &transformed[..],
        &[0x01u8],
    ]));
    let mut hmac_key_arr = [0u8; 64];
    hmac_key_arr.copy_from_slice(&hmac_key[..]);
    let header_hmac_key = block_hmac_key(u64::MAX, &hmac_key_arr);
    let expected_header_hmac = hmac_sha256(&header_hmac_key, &[header_bytes])?;
    if expected_header_hmac.as_slice() != stored_header_hmac {
        return Err(bad_credentials());
    }
    let blocks_cipher = read_kdbx4_hmac_blocks(
        &bytes[header_end + 64..],
        &hmac_key_arr,
    )?;
    let decrypted = match cipher_uuid {
        AES256_UUID => {
            if iv.len() != 16 {
                return Err(invalid("KDBX 4 AES 加密 IV 长度非法"));
            }
            let mut iv_arr = [0u8; 16];
            iv_arr.copy_from_slice(&iv);
            aes256_cbc_decrypt(&cipher_key, &iv_arr, &blocks_cipher)?
        }
        CHACHA20_UUID => {
            if iv.len() != 12 {
                return Err(invalid("KDBX 4 ChaCha20 加密 IV 长度非法"));
            }
            let mut data = blocks_cipher.to_vec();
            let mut cipher = ChaCha20::new_from_slices(&cipher_key[..], &iv[..])
                .map_err(|_| invalid("KDBX 4 ChaCha20 初始化失败"))?;
            cipher.apply_keystream(&mut data);
            Zeroizing::new(data)
        }
        _ => return Err(invalid("不支持的 KDBX 4 外层加密算法")),
    };
    let payload = if compression == 1 {
        gzip_decompress(&decrypted)?
    } else {
        decrypted
    };
    let (inner_stream_id, inner_key, xml_offset) = parse_kdbx4_inner_header(&payload)?;
    let xml = &payload[xml_offset..];
    let mut protected = ProtectedStream::from_headers(inner_stream_id, &inner_key)?;
    parse_xml_records(xml, &mut protected)
}

fn read_kdbx4_hmac_blocks(
    data: &[u8],
    hmac_key: &[u8; 64],
) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    let mut cursor = ByteCursor::new(data);
    let mut out = Zeroizing::new(Vec::new());
    let mut index = 0u64;
    loop {
        let stored_hmac = cursor.take(32)?;
        let size = cursor.i32_le()?;
        if size < 0 {
            return Err(invalid("KDBX 4 数据块长度非法"));
        }
        let block = cursor.take(size as usize)?;
        let key = block_hmac_key(index, hmac_key);
        let index_bytes = index.to_le_bytes();
        let size_bytes = size.to_le_bytes();
        let computed = hmac_sha256(&key, &[&index_bytes, &size_bytes, block])?;
        if computed.as_slice() != stored_hmac {
            return Err(bad_credentials());
        }
        if size == 0 {
            break;
        }
        if out.len() + size as usize > MAX_DECOMPRESSED_BYTES {
            return Err(invalid("KDBX 4 载荷超过大小上限"));
        }
        out.extend_from_slice(block);
        index += 1;
    }
    Ok(out)
}

fn parse_kdbx4_inner_header(
    data: &[u8],
) -> Result<(u32, Zeroizing<Vec<u8>>, usize), IpcError> {
    let mut cursor = ByteCursor::new(data);
    let mut stream_id = 0u32;
    let mut key = Zeroizing::new(Vec::new());
    let mut saw_end = false;
    loop {
        if cursor.remaining() == 0 {
            break;
        }
        let field_id = cursor.u8()?;
        let field_len = cursor.u32_le()? as usize;
        let field_data = cursor.take(field_len)?;
        match field_id {
            0x00 => {
                saw_end = true;
                break;
            }
            0x01 => {
                if field_data.len() != 4 {
                    return Err(invalid("KDBX 4 内层流标识长度非法"));
                }
                stream_id =
                    u32::from_le_bytes([field_data[0], field_data[1], field_data[2], field_data[3]]);
            }
            0x02 => *key = field_data.to_vec(),
            0x03 => {}
            _ => {}
        }
    }
    if !saw_end {
        return Err(invalid("KDBX 4 内层头缺少结束标记"));
    }
    let offset = cursor.pos;
    if offset >= data.len() {
        return Err(invalid("KDBX 4 缺少 XML 正文"));
    }
    Ok((stream_id, key, offset))
}

// ---------------------------------------------------------------------------
// XML 解析（跳过 History / RecycleBin，解密 Protected 值）
// ---------------------------------------------------------------------------

#[derive(Default)]
struct GroupCtx {
    name: String,
    uuid: String,
    depth: usize,
    is_recycle: bool,
}

struct EntryBuilder {
    row_number: u64,
    strings: Vec<(String, String)>,
    tags: String,
    direct_totp: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Capture {
    None,
    RecycleBinUuid,
    GroupName,
    GroupUuid,
    Tags,
    StringKey,
    StringValue,
    DirectTotp,
}

fn is_recycle_name(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    matches!(
        lower.as_str(),
        "recycle bin" | "recyclebin" | "回收站" | "垃圾箱" | "trash" | "deleted items"
    )
}

fn attr_is_protected(event: &quick_xml::events::BytesStart<'_>) -> bool {
    for attribute in event.attributes().with_checks(false) {
        if let Ok(attribute) = attribute {
            if attribute.key.as_ref().eq_ignore_ascii_case(b"Protected") {
                let value = attribute.value.as_ref();
                return value.eq_ignore_ascii_case(b"true") || value == b"1";
            }
        }
    }
    false
}

fn parse_xml_records(
    xml: &[u8],
    protected: &mut ProtectedStream,
) -> Result<(Vec<ParsedRecord>, u64, Vec<String>), IpcError> {
    let mut reader = Reader::from_reader(xml);
    reader.trim_text(true);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut group_stack: Vec<GroupCtx> = Vec::new();
    let mut in_meta = false;
    let mut meta_depth = 0usize;
    let mut history_depth: Option<usize> = None;
    let mut skip_entry_depth: Option<usize> = None;
    let mut current: Option<EntryBuilder> = None;
    let mut recycle_bin_uuid = String::new();
    let mut capture = Capture::None;
    let mut capture_buf = String::new();
    let mut pending_key = String::new();
    let mut string_protected = false;
    let mut in_string = false;
    let mut row_counter = 0u64;
    let mut skipped_recycle = 0u64;
    let mut records: Vec<ParsedRecord> = Vec::new();

    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(|err| invalid(format!("KeePass XML 解析失败: {err}")))?;
        match event {
            Event::Start(ref event) => {
                depth += 1;
                if history_depth.is_some() || skip_entry_depth.is_some() {
                    buf.clear();
                    continue;
                }
                match event.name().as_ref() {
                    b"Meta" => {
                        in_meta = true;
                        meta_depth = depth;
                    }
                    b"RecycleBinUUID" if in_meta => {
                        capture = Capture::RecycleBinUuid;
                        capture_buf.clear();
                    }
                    b"Group" => {
                        let parent_recycle =
                            group_stack.last().map(|group| group.is_recycle).unwrap_or(false);
                        group_stack.push(GroupCtx {
                            name: String::new(),
                            uuid: String::new(),
                            depth,
                            is_recycle: parent_recycle,
                        });
                    }
                    b"Name"
                        if !in_meta
                            && group_stack
                                .last()
                                .map(|group| group.depth + 1 == depth)
                                .unwrap_or(false) =>
                    {
                        capture = Capture::GroupName;
                        capture_buf.clear();
                    }
                    b"UUID"
                        if !in_meta
                            && group_stack
                                .last()
                                .map(|group| group.depth + 1 == depth)
                                .unwrap_or(false) =>
                    {
                        capture = Capture::GroupUuid;
                        capture_buf.clear();
                    }
                    b"Entry" => {
                        let recycle = group_stack.iter().any(|group| group.is_recycle);
                        if recycle {
                            skipped_recycle += 1;
                            skip_entry_depth = Some(depth);
                        } else {
                            row_counter += 1;
                            current = Some(EntryBuilder {
                                row_number: row_counter,
                                strings: Vec::new(),
                                tags: String::new(),
                                direct_totp: None,
                            });
                        }
                    }
                    b"History" if current.is_some() => {
                        history_depth = Some(depth);
                    }
                    b"Tags" if current.is_some() => {
                        capture = Capture::Tags;
                        capture_buf.clear();
                    }
                    b"TimeOtp-Secret-Base32" if current.is_some() => {
                        capture = Capture::DirectTotp;
                        capture_buf.clear();
                    }
                    b"String" if current.is_some() => {
                        in_string = true;
                        pending_key.clear();
                    }
                    b"Key" if in_string => {
                        capture = Capture::StringKey;
                        capture_buf.clear();
                    }
                    b"Value" if in_string => {
                        string_protected = attr_is_protected(event);
                        capture = Capture::StringValue;
                        capture_buf.clear();
                    }
                    _ => {}
                }
            }
            Event::Empty(ref event) => {
                depth += 1;
                if history_depth.is_none() && skip_entry_depth.is_none() {
                    if event.name().as_ref() == b"Value" && in_string {
                        if let Some(entry) = current.as_mut() {
                            entry.strings.push((pending_key.clone(), String::new()));
                        }
                    }
                }
                depth -= 1;
            }
            Event::Text(ref event) => {
                if history_depth.is_none()
                    && skip_entry_depth.is_none()
                    && capture != Capture::None
                {
                    let text = event
                        .unescape()
                        .map_err(|_| invalid("KeePass XML 文本实体非法"))?;
                    capture_buf.push_str(&text);
                }
            }
            Event::CData(ref event) => {
                if history_depth.is_none()
                    && skip_entry_depth.is_none()
                    && capture != Capture::None
                {
                    capture_buf.push_str(&String::from_utf8_lossy(event.as_ref()));
                }
            }
            Event::End(ref event) => {
                if let Some(history) = history_depth {
                    if depth == history {
                        history_depth = None;
                    }
                    depth = depth.saturating_sub(1);
                    buf.clear();
                    continue;
                }
                if let Some(skip_depth) = skip_entry_depth {
                    if depth == skip_depth {
                        skip_entry_depth = None;
                    }
                    depth = depth.saturating_sub(1);
                    buf.clear();
                    continue;
                }
                match event.name().as_ref() {
                    b"Meta" if in_meta && depth == meta_depth => {
                        in_meta = false;
                    }
                    b"RecycleBinUUID" if capture == Capture::RecycleBinUuid => {
                        recycle_bin_uuid = capture_buf.trim().to_string();
                        capture = Capture::None;
                        capture_buf.clear();
                    }
                    b"Name" if capture == Capture::GroupName => {
                        if let Some(group) = group_stack.last_mut() {
                            group.name = capture_buf.trim().to_string();
                            if is_recycle_name(&group.name) {
                                group.is_recycle = true;
                            }
                        }
                        capture = Capture::None;
                        capture_buf.clear();
                    }
                    b"UUID" if capture == Capture::GroupUuid => {
                        if let Some(group) = group_stack.last_mut() {
                            group.uuid = capture_buf.trim().to_string();
                            if !recycle_bin_uuid.is_empty()
                                && group.uuid == recycle_bin_uuid
                            {
                                group.is_recycle = true;
                            }
                        }
                        capture = Capture::None;
                        capture_buf.clear();
                    }
                    b"Tags" if capture == Capture::Tags => {
                        if let Some(entry) = current.as_mut() {
                            entry.tags = capture_buf.trim().to_string();
                        }
                        capture = Capture::None;
                        capture_buf.clear();
                    }
                    b"TimeOtp-Secret-Base32" if capture == Capture::DirectTotp => {
                        if let Some(entry) = current.as_mut() {
                            entry.direct_totp = Some(capture_buf.trim().to_string());
                        }
                        capture = Capture::None;
                        capture_buf.clear();
                    }
                    b"Key" if capture == Capture::StringKey => {
                        pending_key = capture_buf.trim().to_string();
                        capture = Capture::None;
                        capture_buf.clear();
                    }
                    b"Value" if capture == Capture::StringValue => {
                        let value = if string_protected {
                            let compact: String =
                                capture_buf.chars().filter(|ch| !ch.is_whitespace()).collect();
                            if compact.is_empty() {
                                String::new()
                            } else {
                                let decoded = BASE64_STD
                                    .decode(compact.as_bytes())
                                    .map_err(|_| invalid("KDBX 受保护字段 Base64 解码失败"))?;
                                let mut bytes = Zeroizing::new(decoded);
                                protected.apply(&mut bytes[..]);
                                String::from_utf8(bytes.to_vec())
                                    .map_err(|_| invalid("KDBX 受保护字段不是合法 UTF-8"))?
                            }
                        } else {
                            capture_buf.clone()
                        };
                        if let Some(entry) = current.as_mut() {
                            entry.strings.push((pending_key.clone(), value));
                        }
                        string_protected = false;
                        capture = Capture::None;
                        capture_buf.clear();
                    }
                    b"String" => {
                        in_string = false;
                        pending_key.clear();
                    }
                    b"Entry" => {
                        if let Some(entry) = current.take() {
                            let group_path = group_stack
                                .iter()
                                .filter(|group| !group.name.is_empty())
                                .map(|group| group.name.as_str())
                                .collect::<Vec<_>>()
                                .join("/");
                            if let Some(record) = build_record(entry, &group_path) {
                                records.push(ParsedRecord {
                                    row_number: row_counter,
                                    record,
                                });
                            }
                        }
                    }
                    b"Group" => {
                        if group_stack
                            .last()
                            .map(|group| group.depth == depth)
                            .unwrap_or(false)
                        {
                            group_stack.pop();
                        }
                    }
                    _ => {}
                }
                depth = depth.saturating_sub(1);
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    let mut warnings = Vec::new();
    if skipped_recycle > 0 {
        warnings.push(format!(
            "已跳过 {skipped_recycle} 条回收站分组中的 KeePass 条目"
        ));
    }
    Ok((records, row_counter, warnings))
}

fn build_record(entry: EntryBuilder, group_path: &str) -> Option<ImportRecord> {
    let find = |keys: &[&str]| -> Option<String> {
        for key in keys {
            for (entry_key, value) in &entry.strings {
                if entry_key.eq_ignore_ascii_case(key) && !value.trim().is_empty() {
                    return Some(value.clone());
                }
            }
        }
        None
    };
    let title = find(&["Title"]).unwrap_or_default();
    let username = find(&["UserName"]).unwrap_or_default();
    let password = find(&["Password"]).unwrap_or_default();
    let url = find(&["URL"]).unwrap_or_default();
    let notes = find(&["Notes"]).unwrap_or_default();
    let totp_raw = find(&[
        "otp",
        "TimeOtp-Secret-Base32",
        "TOTP Seed",
        "totp",
        "TimeOtp-Secret",
    ])
    .or_else(|| entry.direct_totp.clone());
    if title.trim().is_empty()
        && username.trim().is_empty()
        && password.is_empty()
        && url.trim().is_empty()
        && notes.trim().is_empty()
        && totp_raw.is_none()
        && entry.tags.trim().is_empty()
    {
        return None;
    }
    let display_name = if !title.trim().is_empty() {
        title.trim().to_string()
    } else if !username.trim().is_empty() {
        username.trim().to_string()
    } else if !url.trim().is_empty() {
        url.trim().to_string()
    } else {
        format!("KeePass 条目 {}", entry.row_number)
    };
    let login_url = (!url.trim().is_empty()).then(|| url.trim().to_string());
    let platform_name = login_url.as_deref().and_then(derive_platform_name);
    let totp_secret = totp_raw.as_deref().and_then(extract_totp_secret);
    let mut notes_parts: Vec<String> = Vec::new();
    if !notes.trim().is_empty() {
        notes_parts.push(notes.trim().to_string());
    }
    if !entry.tags.trim().is_empty() {
        notes_parts.push(format!("Tags: {}", entry.tags.trim()));
    }
    let notes_value = if notes_parts.is_empty() {
        None
    } else {
        Some(notes_parts.join("\n"))
    };
    let mut record = ImportRecord::new(ImportRecordKind::Account, display_name);
    record.platform_name = platform_name;
    record.login_url = login_url;
    record.username = (!username.trim().is_empty()).then(|| username.trim().to_string());
    record.password = (!password.is_empty()).then_some(password);
    record.totp_secret = totp_secret;
    record.notes = notes_value;
    record.group_name = (!group_path.is_empty()).then(|| group_path.to_string());
    Some(record)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex_nibble(bytes[index + 1]), hex_nibble(bytes[index + 2]))
            {
                out.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn normalize_totp_secret(raw: &str) -> Option<String> {
    let normalized: String = raw
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    valid_totp_secret(&normalized).then_some(normalized)
}

fn extract_totp_secret(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let query = trimmed.split_once('?')?.1;
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                if key.eq_ignore_ascii_case("secret") {
                    let decoded = percent_decode(value);
                    if let Some(secret) = normalize_totp_secret(&decoded) {
                        return Some(secret);
                    }
                }
            }
        }
        return None;
    }
    normalize_totp_secret(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn hex_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(TABLE[(byte >> 4) as usize] as char);
            out.push(TABLE[(byte & 0x0f) as usize] as char);
        }
        out
    }

    fn gzip_compress(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn protected_encode(stream: &mut ProtectedStream, plaintext: &str) -> String {
        let mut bytes = plaintext.as_bytes().to_vec();
        stream.apply(&mut bytes);
        BASE64_STD.encode(bytes)
    }

    fn sample_xml(protected_stream_key: &[u8], stream_id: u32) -> String {
        let mut stream = ProtectedStream::from_headers(stream_id, protected_stream_key).unwrap();
        let password = protected_encode(&mut stream, "S3cret!Kdbx");
        let otp = protected_encode(&mut stream, "JBSWY3DPEHPK3PXP");
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeePassFile><Meta><RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAA==</RecycleBinUUID></Meta><Root><Group><UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID><Name>Personal</Name><Group><UUID>ERITFBUWFxgZGhscHR4fIA==</UUID><Name>Work</Name><Entry><UUID>ISIjJCUmJygpKissLS4v</UUID><String><Key>Title</Key><Value>Example Bank</Value></String><String><Key>UserName</Key><Value>alice@example.com</Value></String><String><Key>Password</Key><Value Protected=\"True\">{password}</Value></String><String><Key>URL</Key><Value>https://bank.example.com/login</Value></String><String><Key>Notes</Key><Value>safe note</Value></String><String><Key>otp</Key><Value Protected=\"True\">{otp}</Value></String><Tags>work;finance</Tags><History><Entry><String><Key>Title</Key><Value>Old Title</Value></String></Entry></History></Entry></Group><Group><UUID>MTIzNDU2Nzg5MDEyMzQ1Ng==</UUID><Name>Recycle Bin</Name><Entry><String><Key>Title</Key><Value>Deleted Item</Value></String></Entry></Group></Group></Root></KeePassFile>"
        )
    }

    fn kdbx3_header(
        master_seed: &[u8; 32],
        transform_seed: &[u8; 32],
        rounds: u64,
        iv: &[u8; 16],
        protected_key: &[u8; 32],
        start_bytes: &[u8; 32],
        compression: u32,
    ) -> Vec<u8> {
        let mut header = Vec::new();
        header.extend_from_slice(&SIGNATURE_1.to_le_bytes());
        header.extend_from_slice(&SIGNATURE_2.to_le_bytes());
        header.extend_from_slice(&0x0003_0001u32.to_le_bytes());
        let mut field = |id: u8, data: &[u8]| {
            header.push(id);
            header.extend_from_slice(&(data.len() as u16).to_le_bytes());
            header.extend_from_slice(data);
        };
        field(0x02, &AES256_UUID);
        field(0x03, &compression.to_le_bytes());
        field(0x04, master_seed);
        field(0x05, transform_seed);
        field(0x06, &rounds.to_le_bytes());
        field(0x07, iv);
        field(0x08, protected_key);
        field(0x09, start_bytes);
        field(0x0A, &2u32.to_le_bytes());
        field(0x00, b"\r\n\r\n");
        header
    }

    fn build_kdbx3(
        passphrase: Option<&str>,
        key_file: Option<&str>,
        xml: &str,
    ) -> Vec<u8> {
        let master_seed = [1u8; 32];
        let transform_seed = [2u8; 32];
        let iv = [3u8; 16];
        let protected_key = [4u8; 32];
        let start_bytes = [5u8; 32];
        let rounds = 16u64;
        let composite = build_composite_key(passphrase, key_file).unwrap();
        let transformed = aes_kdf_transform(&composite, &transform_seed, rounds);
        let cipher_key = sha256_parts(&[&master_seed, &transformed[..]]);
        let compressed = gzip_compress(xml.as_bytes());
        let mut hashed = Vec::new();
        let chunk_size = 128usize;
        let mut index = 0u32;
        for chunk in compressed.chunks(chunk_size) {
            hashed.extend_from_slice(&index.to_le_bytes());
            hashed.extend_from_slice(&Sha256::digest(chunk));
            hashed.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            hashed.extend_from_slice(chunk);
            index += 1;
        }
        hashed.extend_from_slice(&index.to_le_bytes());
        hashed.extend_from_slice(&[0u8; 32]);
        hashed.extend_from_slice(&0u32.to_le_bytes());
        let mut payload = Vec::new();
        payload.extend_from_slice(&start_bytes);
        payload.extend_from_slice(&hashed);
        let ciphertext = aes256_cbc_encrypt(&cipher_key, &iv, &payload);
        let header = kdbx3_header(
            &master_seed,
            &transform_seed,
            rounds,
            &iv,
            &protected_key,
            &start_bytes,
            1,
        );
        let mut file = header;
        file.extend_from_slice(&ciphertext);
        file
    }

    fn variant_bytes(entries: &[(&str, u8, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x0100u16.to_le_bytes());
        for (name, kind, value) in entries {
            out.push(*kind);
            out.extend_from_slice(&(name.len() as u32).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&(value.len() as u32).to_le_bytes());
            out.extend_from_slice(value);
        }
        out.push(0);
        out
    }

    fn argon2_params(memory_kib: u64, iterations: u64, parallelism: u32) -> BTreeMap<String, VariantValue> {
        let mut map = BTreeMap::new();
        map.insert(
            "$UUID".to_string(),
            VariantValue::Bytes(KDF_ARGON2ID_UUID.to_vec()),
        );
        map.insert("S".to_string(), VariantValue::Bytes(vec![9u8; 32]));
        map.insert("P".to_string(), VariantValue::U32(parallelism));
        map.insert("M".to_string(), VariantValue::U64(memory_kib * 1024));
        map.insert("I".to_string(), VariantValue::U64(iterations));
        map.insert("V".to_string(), VariantValue::U32(0x13));
        map
    }

    fn build_kdbx4(
        passphrase: Option<&str>,
        key_file: Option<&str>,
        xml: &str,
        kdf_map: &BTreeMap<String, VariantValue>,
        outer_chacha20: bool,
    ) -> Vec<u8> {
        let master_seed = [6u8; 32];
        let iv_bytes: Vec<u8> = if outer_chacha20 {
            vec![7u8; 12]
        } else {
            vec![7u8; 16]
        };
        let protected_key = [8u8; 32];
        let composite = build_composite_key(passphrase, key_file).unwrap();
        let transformed = derive_kdbx4_kdf(kdf_map, &composite).unwrap();
        let cipher_key = sha256_parts(&[&master_seed, &transformed[..]]);
        let hmac_key = sha512_parts(&[&master_seed, &transformed[..], &[1u8]]);
        let mut hmac_key_arr = [0u8; 64];
        hmac_key_arr.copy_from_slice(&hmac_key);
        let mut inner = Vec::new();
        let mut inner_field = |id: u8, data: &[u8]| {
            inner.push(id);
            inner.extend_from_slice(&(data.len() as u32).to_le_bytes());
            inner.extend_from_slice(data);
        };
        inner_field(0x01, &3u32.to_le_bytes());
        inner_field(0x02, &protected_key);
        inner_field(0x00, &[]);
        let mut plain = inner;
        plain.extend_from_slice(xml.as_bytes());
        let compressed = gzip_compress(&plain);
        let ciphertext = if outer_chacha20 {
            let mut data = compressed;
            let mut cipher = ChaCha20::new_from_slices(&cipher_key, &iv_bytes).unwrap();
            cipher.apply_keystream(&mut data);
            data
        } else {
            let mut iv_arr = [0u8; 16];
            iv_arr.copy_from_slice(&iv_bytes);
            aes256_cbc_encrypt(&cipher_key, &iv_arr, &compressed).to_vec()
        };
        let mut block_stream = Vec::new();
        let mut index = 0u64;
        for chunk in ciphertext.chunks(100) {
            let key = block_hmac_key(index, &hmac_key_arr);
            let index_bytes = index.to_le_bytes();
            let size_bytes = (chunk.len() as i32).to_le_bytes();
            let hmac = hmac_sha256(&key, &[&index_bytes, &size_bytes, chunk]).unwrap();
            block_stream.extend_from_slice(&hmac);
            block_stream.extend_from_slice(&size_bytes);
            block_stream.extend_from_slice(chunk);
            index += 1;
        }
        {
            let key = block_hmac_key(index, &hmac_key_arr);
            let index_bytes = index.to_le_bytes();
            let size_bytes = 0i32.to_le_bytes();
            let hmac = hmac_sha256(&key, &[&index_bytes, &size_bytes]).unwrap();
            block_stream.extend_from_slice(&hmac);
            block_stream.extend_from_slice(&size_bytes);
        }
        let mut kdf_entries: Vec<(&str, u8, Vec<u8>)> = Vec::new();
        for (name, value) in kdf_map {
            match value {
                VariantValue::Bytes(bytes) => kdf_entries.push((name, 0x42, bytes.clone())),
                VariantValue::U32(v) => kdf_entries.push((name, 0x04, v.to_le_bytes().to_vec())),
                VariantValue::U64(v) => kdf_entries.push((name, 0x05, v.to_le_bytes().to_vec())),
                VariantValue::Bool(v) => kdf_entries.push((name, 0x08, vec![u8::from(*v)])),
                VariantValue::I32(v) => kdf_entries.push((name, 0x0C, v.to_le_bytes().to_vec())),
                VariantValue::I64(v) => kdf_entries.push((name, 0x0D, v.to_le_bytes().to_vec())),
                VariantValue::Str(v) => kdf_entries.push((name, 0x18, v.as_bytes().to_vec())),
            }
        }
        let kdf_bytes = variant_bytes(&kdf_entries);
        let mut header = Vec::new();
        header.extend_from_slice(&SIGNATURE_1.to_le_bytes());
        header.extend_from_slice(&SIGNATURE_2.to_le_bytes());
        header.extend_from_slice(&0x0004_0000u32.to_le_bytes());
        let mut field = |id: u8, data: &[u8]| {
            header.push(id);
            header.extend_from_slice(&(data.len() as u32).to_le_bytes());
            header.extend_from_slice(data);
        };
        field(
            0x02,
            if outer_chacha20 {
                &CHACHA20_UUID
            } else {
                &AES256_UUID
            },
        );
        field(0x03, &1u32.to_le_bytes());
        field(0x04, &master_seed);
        field(0x07, &iv_bytes);
        field(0x0B, &kdf_bytes);
        field(0x00, b"\r\n\r\n");
        let header_hash = Sha256::digest(&header);
        let header_hmac_key = block_hmac_key(u64::MAX, &hmac_key_arr);
        let header_hmac = hmac_sha256(&header_hmac_key, &[&header]).unwrap();
        let mut file = header;
        file.extend_from_slice(&header_hash);
        file.extend_from_slice(&header_hmac);
        file.extend_from_slice(&block_stream);
        file
    }

    fn temp_path(tag: &str, file_name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-kdbx-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(file_name)
    }

    #[test]
    fn aes256_fips197_appendix_c3_vector() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let plaintext: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let round_keys = aes256_expand_key(&key);
        let mut block = plaintext;
        aes256_encrypt_block(&round_keys, &mut block);
        assert_eq!(block, expected);
        let inv = inverse_sbox();
        aes256_decrypt_block(&round_keys, &inv, &mut block);
        assert_eq!(block, plaintext);
    }

    #[test]
    fn kdbx3_roundtrip_password_salsa20_and_wrong_password() {
        let xml = sample_xml(&[4u8; 32], 2);
        let file = build_kdbx3(Some("Correct-Horse-9!"), None, &xml);
        let path = temp_path("kdbx3", "vault.kdbx");
        std::fs::write(&path, &file).unwrap();

        let parsed = parse_file(&path, Some("Correct-Horse-9!"), None).unwrap();
        assert_eq!(parsed.format, ImportSourceFormat::KeepassKdbx);
        assert_eq!(parsed.records.len(), 1);
        let record = &parsed.records[0].record;
        assert_eq!(record.display_name, "Example Bank");
        assert_eq!(record.username.as_deref(), Some("alice@example.com"));
        assert_eq!(record.password.as_deref(), Some("S3cret!Kdbx"));
        assert_eq!(record.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(record.login_url.as_deref(), Some("https://bank.example.com/login"));
        assert_eq!(record.platform_name.as_deref(), Some("bank.example.com"));
        assert_eq!(record.group_name.as_deref(), Some("Personal/Work"));
        let notes = record.notes.as_deref().unwrap_or("");
        assert!(notes.contains("safe note"));
        assert!(notes.contains("work;finance"));
        assert!(!notes.contains("Old Title"));
        assert!(parsed.warnings.iter().any(|w| w.contains("回收站")));

        let err = parse_file(&path, Some("Wrong-Passphrase-1!"), None).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
        assert!(!err.message.contains("Wrong-Passphrase-1!"));

        let err = parse_file(&path, None, None).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn kdbx4_roundtrip_argon2id_aes_cbc_chacha20_inner() {
        let xml = sample_xml(&[8u8; 32], 3);
        let kdf = argon2_params(1024, 1, 1);
        let file = build_kdbx4(Some("Correct-Horse-9!"), None, &xml, &kdf, false);
        let path = temp_path("kdbx4aes", "vault.kdbx");
        std::fs::write(&path, &file).unwrap();
        let parsed = parse_file(&path, Some("Correct-Horse-9!"), None).unwrap();
        assert_eq!(parsed.records.len(), 1);
        let record = &parsed.records[0].record;
        assert_eq!(record.display_name, "Example Bank");
        assert_eq!(record.password.as_deref(), Some("S3cret!Kdbx"));
        assert_eq!(record.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        let err = parse_file(&path, Some("Wrong-Passphrase-1!"), None).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn kdbx4_roundtrip_aes_kdf_chacha20_outer() {
        let xml = sample_xml(&[8u8; 32], 3);
        let mut kdf = BTreeMap::new();
        kdf.insert(
            "$UUID".to_string(),
            VariantValue::Bytes(KDF_AES_KDBX4_UUID.to_vec()),
        );
        kdf.insert("S".to_string(), VariantValue::Bytes(vec![9u8; 32]));
        kdf.insert("R".to_string(), VariantValue::U64(8));
        let file = build_kdbx4(Some("Correct-Horse-9!"), None, &xml, &kdf, true);
        let path = temp_path("kdbx4chacha", "vault.kdbx");
        std::fs::write(&path, &file).unwrap();
        let parsed = parse_file(&path, Some("Correct-Horse-9!"), None).unwrap();
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].record.password.as_deref(), Some("S3cret!Kdbx"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn kdbx_supports_key_file_variants() {
        let xml = sample_xml(&[4u8; 32], 2);
        let key_bytes = [0x5au8; 32];
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-kdbx-keyfile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key_hash = Sha256::digest(key_bytes);
        let hash_prefix = hex_encode(&key_hash[..4]);
        let key_hex = hex_encode(&key_bytes);
        let key_b64 = BASE64_STD.encode(key_bytes);
        let variants: Vec<(&str, Vec<u8>)> = vec![
            (
                "xml_v1.key",
                format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{key_b64}</Data></Key></KeyFile>"
                )
                .into_bytes(),
            ),
            (
                "xml_v2.key",
                format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeyFile><Meta><Version>2.00</Version></Meta><Key><Data Hash=\"{hash_prefix}\">{key_hex}</Data></Key></KeyFile>"
                )
                .into_bytes(),
            ),
            ("raw32.key", key_bytes.to_vec()),
            ("hex64.key", key_hex.into_bytes()),
            ("arbitrary.key", b"arbitrary key file content".to_vec()),
        ];
        for (name, content) in &variants {
            let key_path = dir.join(name);
            std::fs::write(&key_path, content).unwrap();
            let file_path = dir.join(format!("vault-{name}.kdbx"));
            let key_path_str = key_path.to_string_lossy().to_string();
            let file = build_kdbx3(None, Some(&key_path_str), &xml);
            std::fs::write(&file_path, &file).unwrap();
            let parsed = parse_file(&file_path, None, Some(&key_path_str)).unwrap();
            assert_eq!(parsed.records.len(), 1, "密钥文件变体应可解密: {name}");
            assert_eq!(
                parsed.records[0].record.password.as_deref(),
                Some("S3cret!Kdbx")
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kdbx_probe_requires_passphrase_until_credentials_given() {
        use crate::core::import::test_support::ImportHarness;
        let harness = ImportHarness::new("kdbx-probe");
        let xml = sample_xml(&[4u8; 32], 2);
        let file = build_kdbx3(Some("Correct-Horse-9!"), None, &xml);
        let path = harness.write_input("probe.kdbx", &file);
        let path_str = path.to_string_lossy().to_string();
        let probe =
            crate::core::import::parsers::probe_file(&path_str, None, &harness.data_dir, None, None)
                .unwrap();
        assert_eq!(probe.detected_format, ImportSourceFormat::KeepassKdbx);
        assert!(probe.requires_passphrase);
        assert_eq!(probe.total_rows, 0);

        let probe = crate::core::import::parsers::probe_file(
            &path_str,
            None,
            &harness.data_dir,
            Some("Correct-Horse-9!"),
            None,
        )
        .unwrap();
        assert_eq!(probe.detected_format, ImportSourceFormat::KeepassKdbx);
        assert!(!probe.requires_passphrase);
        assert_eq!(probe.total_rows, 1);

        let parsed = crate::core::import::parsers::parse_import_with_credentials(
            &path_str,
            ImportSourceFormat::KeepassKdbx,
            &[],
            &harness.data_dir,
            Some("Correct-Horse-9!"),
            None,
        )
        .unwrap();
        assert_eq!(parsed.records.len(), 1);
    }

    #[test]
    fn kdbx_rejects_invalid_magic_and_version() {
        let path = temp_path("badmagic", "bad.kdbx");
        std::fs::write(&path, b"not a kdbx file at all").unwrap();
        let err = parse_file(&path, Some("pass"), None).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
        let mut bad_version = Vec::new();
        bad_version.extend_from_slice(&SIGNATURE_1.to_le_bytes());
        bad_version.extend_from_slice(&SIGNATURE_2.to_le_bytes());
        bad_version.extend_from_slice(&0x0009_0000u32.to_le_bytes());
        std::fs::write(&path, &bad_version).unwrap();
        let err = parse_file(&path, Some("pass"), None).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn aud_v26_34_rejects_excessive_kdf_parameters_without_allocating() {
        let mut aes_params = BTreeMap::new();
        aes_params.insert("$UUID".to_string(), VariantValue::Bytes(KDF_AES_KDBX4_UUID.to_vec()));
        aes_params.insert("S".to_string(), VariantValue::Bytes(vec![7u8; 32]));
        aes_params.insert("R".to_string(), VariantValue::U64(MAX_KDBX_AES_ROUNDS + 1));
        let err = derive_kdbx4_kdf(&aes_params, &[1u8; 32]).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);

        let mut argon_params = BTreeMap::new();
        argon_params.insert("$UUID".to_string(), VariantValue::Bytes(KDF_ARGON2ID_UUID.to_vec()));
        argon_params.insert("S".to_string(), VariantValue::Bytes(vec![9u8; 16]));
        argon_params.insert("P".to_string(), VariantValue::U32(2));
        argon_params.insert(
            "M".to_string(),
            VariantValue::U64(MAX_KDBX_ARGON2_MEMORY_BYTES + 1024),
        );
        argon_params.insert("I".to_string(), VariantValue::U64(2));
        argon_params.insert("V".to_string(), VariantValue::U32(0x13));
        let err2 = derive_kdbx4_kdf(&argon_params, &[1u8; 32]).unwrap_err();
        assert_eq!(err2.code, crate::ipc::IpcErrorCode::ValidationFailed);

        argon_params.insert("M".to_string(), VariantValue::U64(64 * 1024));
        argon_params.insert("I".to_string(), VariantValue::U64(MAX_KDBX_ARGON2_ITERATIONS + 1));
        let err3 = derive_kdbx4_kdf(&argon_params, &[1u8; 32]).unwrap_err();
        assert_eq!(err3.code, crate::ipc::IpcErrorCode::ValidationFailed);
    }
}
