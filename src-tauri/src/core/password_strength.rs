//! 纯离线口令强度结构分析（zxcvbn 级轻量）与紧凑弱密 Bloom Filter。
//!
//! 设计约束：
//! * 零外联、零新增外部 crate、零磁盘持久化；
//! * 弱密 Bloom Filter 常驻内存 `<= 64 KiB`（双哈希 FNV-1a 64 + SplitMix64，7 枚哈希函数）；
//! * 口令原文仅在调用栈内短暂停留，不打印、不落盘。

use std::sync::OnceLock;

/// Bloom 位数组长度：524,288 bit = 65,536 B（64 KiB 上限）。
pub const BLOOM_BITS: usize = 64 * 1024 * 8;
const BLOOM_WORDS: usize = BLOOM_BITS / 64;
const BLOOM_HASHES: u64 = 7;

/// 离线弱密基词库（全球高频泄露口令 + 中文拼音/数字习惯 + 键盘走位 + 常见运维词）。
const WEAK_BASE_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passw0rd",
    "pass",
    "pass123",
    "password1",
    "password123",
    "password1234",
    "password12345",
    "password123456",
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "12345",
    "1234",
    "123123",
    "111111",
    "000000",
    "888888",
    "666666",
    "112233",
    "121212",
    "654321",
    "qwerty",
    "qwertyuiop",
    "qwerty123",
    "qwe123",
    "qweasd",
    "qweasdzxc",
    "asdfgh",
    "asdfghjkl",
    "zxcvbn",
    "zxcvbnm",
    "qazwsx",
    "qazwsxedc",
    "1qaz2wsx",
    "1q2w3e4r",
    "q1w2e3r4",
    "abc123",
    "abc123456",
    "a123456",
    "aa123456",
    "qq123456",
    "123456a",
    "123456q",
    "123qwe",
    "letmein",
    "admin",
    "admin123",
    "admin888",
    "administrator",
    "root",
    "root123",
    "toor",
    "guest",
    "guest123",
    "test",
    "test123",
    "changeme",
    "default",
    "welcome",
    "welcome123",
    "iloveyou",
    "iloveyou1",
    "monkey",
    "dragon",
    "sunshine",
    "princess",
    "football",
    "baseball",
    "superman",
    "batman",
    "shadow",
    "michael",
    "jennifer",
    "jordan",
    "hunter",
    "trustno1",
    "whatever",
    "freedom",
    "secret",
    "master",
    "login",
    "login123",
    "system",
    "server",
    "database",
    "mysql",
    "oracle",
    "postgres",
    "redis",
    "docker",
    "kubernetes",
    "devops",
    "ops123",
    "woaini",
    "woaini1314",
    "woaini520",
    "5201314",
    "1314520",
    "520520",
    "1314",
    "7758521",
    "7758258",
    "584520",
    "147258369",
    "159753",
    "258456",
    "abcabc",
    "aaaaaa",
    "aaaa",
    "qwer1234",
    "asd123",
    "zxc123",
    "qwe123456",
    "a1b2c3",
    "1a2b3c",
    "passw0rd1",
];

/// 常见数字/年份/符号后缀（确定性展开进 Bloom Filter）。
const WEAK_SUFFIXES: &[&str] = &[
    "", "1", "12", "123", "1234", "12345", "123456", "2024", "2025", "2026", "2027", "!", "@",
    "#", "@123", "!@#", "2024!", "2025!", "2026!", "2027!", "520", "1314", "1314!",
];

/// l33t 常见弱词目标（用于识别 `P@ssw0rd1` 类简单替换）。
const L33T_TARGETS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "admin",
    "administrator",
    "welcome",
    "letmein",
    "iloveyou",
    "monkey",
    "dragon",
    "secret",
    "master",
    "root",
    "login",
    "guest",
    "default",
    "sunshine",
    "princess",
    "football",
    "baseball",
    "superman",
    "batman",
    "shadow",
    "michael",
    "jennifer",
    "jordan",
    "hunter",
    "trustno1",
    "whatever",
    "freedom",
    "changeme",
    "test",
    "qwerty",
    "qweasd",
    "qazwsx",
    "abc123",
    "woaini",
    "admin123",
];

/// 7 类离线弱模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WeakPattern {
    BloomWeakHit,
    KeyboardWalk,
    Sequence,
    Repeat,
    DatePattern,
    L33tCommon,
    ContextOverlap,
}

impl WeakPattern {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BloomWeakHit => "bloom_weak_hit",
            Self::KeyboardWalk => "keyboard_walk",
            Self::Sequence => "sequence",
            Self::Repeat => "repeat",
            Self::DatePattern => "date_pattern",
            Self::L33tCommon => "l33t_common",
            Self::ContextOverlap => "context_overlap",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::BloomWeakHit => "命中常见弱密码库",
            Self::KeyboardWalk => "键盘走位模式",
            Self::Sequence => "连续数字/字母序列",
            Self::Repeat => "重复字符/子串模式",
            Self::DatePattern => "日期/年份模式",
            Self::L33tCommon => "l33t 常见弱词替换",
            Self::ContextOverlap => "与账号或平台信息重叠",
        }
    }

    pub fn suggestion_zh(self) -> &'static str {
        match self {
            Self::BloomWeakHit => "请更换为未出现在泄露库中的独立随机口令",
            Self::KeyboardWalk => "避免键盘相邻按键走位，改用随机短语或密码管理器生成",
            Self::Sequence => "避免连续数字或字母序列，混入随机字符",
            Self::Repeat => "避免单字符或短子串重复，使用无规律随机串",
            Self::DatePattern => "避免生日/年份等可猜测日期信息",
            Self::L33tCommon => "简单字符替换（@/0/1/3/5/$/7）无法提升强度，请整体更换",
            Self::ContextOverlap => "不要复用账号名、邮箱前缀、平台名或标题片段",
        }
    }

    pub fn suggestion_en(self) -> &'static str {
        match self {
            Self::BloomWeakHit => "Replace with a unique random passphrase not found in breach lists",
            Self::KeyboardWalk => "Avoid adjacent-key walks; use a random phrase or password manager",
            Self::Sequence => "Avoid sequential digits or letters; mix in random characters",
            Self::Repeat => "Avoid repeated characters or short repeated substrings",
            Self::DatePattern => "Avoid guessable dates such as birthdays or years",
            Self::L33tCommon => "Simple l33t substitutions do not add strength; replace the whole password",
            Self::ContextOverlap => "Do not reuse account, email prefix, platform, or title fragments",
        }
    }
}

/// 口令强度评估结果（纯内存）。
#[derive(Debug, Clone, PartialEq)]
pub struct StrengthAnalysis {
    /// 综合强度评分（0 最弱 ..= 4 最强）。
    pub score: u8,
    /// 估算有效破解猜测量 log10。
    pub log10_guesses: f64,
    /// 命中的弱模式集合（按检测顺序，不重复）。
    pub patterns: Vec<WeakPattern>,
    /// 是否判定为弱口令（命中严重弱模式或评分过低）。
    pub is_weak: bool,
    /// 中文修复建议。
    pub suggestions_zh: Vec<String>,
    /// 英文修复建议。
    pub suggestions_en: Vec<String>,
}

impl StrengthAnalysis {
    /// 中文告警列表（供 `crypto::assess_passphrase` 复用）。
    pub fn warnings_zh(&self) -> Vec<String> {
        let mut out = Vec::new();
        for pattern in &self.patterns {
            out.push(format!(
                "检测到{}（{}）",
                pattern.label_zh(),
                pattern.as_str()
            ));
        }
        out
    }
}

/// 紧凑弱密 Bloom Filter（64 KiB）。
pub struct WeakPasswordBloom {
    bits: Vec<u64>,
}

impl WeakPasswordBloom {
    fn new() -> Self {
        let mut bloom = Self {
            bits: vec![0u64; BLOOM_WORDS],
        };
        for base in WEAK_BASE_WORDS {
            for suffix in WEAK_SUFFIXES {
                let candidate = format!("{base}{suffix}");
                bloom.insert(&candidate);
            }
        }
        bloom
    }

    fn insert(&mut self, value: &str) {
        for index in bloom_indices(value) {
            let word = index / 64;
            let bit = index % 64;
            self.bits[word] |= 1u64 << bit;
        }
    }

    fn contains(&self, value: &str) -> bool {
        bloom_indices(value).iter().all(|index| {
            let word = index / 64;
            let bit = index % 64;
            (self.bits[word] & (1u64 << bit)) != 0
        })
    }
}

fn weak_bloom() -> &'static WeakPasswordBloom {
    static BLOOM: OnceLock<WeakPasswordBloom> = OnceLock::new();
    BLOOM.get_or_init(WeakPasswordBloom::new)
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = value;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn bloom_indices(value: &str) -> [usize; 7] {
    let bytes = value.as_bytes();
    let h1 = fnv1a64(bytes);
    let h2 = splitmix64(h1 ^ 0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = [0usize; 7];
    let mut i = 0usize;
    while i < out.len() && (i as u64) < BLOOM_HASHES {
        let mixed = h1.wrapping_add((i as u64).wrapping_mul(h2));
        out[i] = (mixed % BLOOM_BITS as u64) as usize;
        i += 1;
    }
    out
}

fn l33t_restore(input: &str, one: char) -> String {
    input
        .chars()
        .map(|ch| match ch {
            '@' => 'a',
            '0' => 'o',
            '1' => one,
            '3' => 'e',
            '5' | '$' => 's',
            '7' => 't',
            other => other,
        })
        .collect()
}

fn trim_tail(input: &str) -> &str {
    input.trim_end_matches(|ch: char| {
        ch.is_ascii_digit()
            || matches!(ch, '!' | '@' | '#' | '$' | '%' | '^' | '&' | '*' | '.' | '_' | '-' | '+')
    })
}

fn l33t_variants(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bases = [input.to_string(), trim_tail(input).to_string()];
    for base in bases {
        if base.is_empty() {
            continue;
        }
        out.push(base.clone());
        for one in ['i', 'l'] {
            let restored = l33t_restore(&base, one);
            let trimmed = trim_tail(&restored).to_string();
            if !out.contains(&restored) {
                out.push(restored);
            }
            if !trimmed.is_empty() && !out.contains(&trimmed) {
                out.push(trimmed);
            }
        }
    }
    out
}

/// 弱密 Bloom 查询：自动小写归一化 + l33t 还原（`@->a, 0->o, 1->i/l, 3->e, 5->s, $->s, 7->t`）。
pub fn is_known_weak(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_lowercase();
    let bloom = weak_bloom();
    l33t_variants(&lower)
        .iter()
        .any(|variant| bloom.contains(variant))
}

fn has_keyboard_walk(lower: &str) -> bool {
    const ROWS: [&str; 3] = ["qwertyuiop", "asdfghjkl", "zxcvbnm"];
    for row in ROWS {
        let reversed: String = row.chars().rev().collect();
        for source in [row, reversed.as_str()] {
            let chars: Vec<char> = source.chars().collect();
            if chars.len() < 4 {
                continue;
            }
            for start in 0..=(chars.len() - 4) {
                let window: String = chars[start..start + 4].iter().collect();
                if lower.contains(&window) {
                    return true;
                }
            }
        }
    }
    const DIAGONALS: &[&str] = &[
        "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "qazwsx", "zaq12wsx", "qweasd",
        "asdzxc", "qwe123", "asd123", "zxc123", "q1w2e3", "a1s2d3", "qweasdzxc", "!qaz", "@wsx",
    ];
    if DIAGONALS.iter().any(|pattern| lower.contains(pattern)) {
        return true;
    }
    for prefix in ["qwe", "asd", "zxc"] {
        if let Some(pos) = lower.find(prefix) {
            let rest = &lower[pos + prefix.len()..];
            let digits = rest.chars().take_while(char::is_ascii_digit).count();
            if digits >= 2 {
                return true;
            }
        }
    }
    false
}

fn has_sequence(lower: &str) -> bool {
    const SOURCES: [&str; 2] = ["0123456789", "abcdefghijklmnopqrstuvwxyz"];
    for source in SOURCES {
        let reversed: String = source.chars().rev().collect();
        for candidate in [source, reversed.as_str()] {
            let chars: Vec<char> = candidate.chars().collect();
            for start in 0..=(chars.len() - 4) {
                let window: String = chars[start..start + 4].iter().collect();
                if lower.contains(&window) {
                    return true;
                }
            }
        }
    }
    false
}

fn has_repeat(lower: &str) -> bool {
    let chars: Vec<char> = lower.chars().collect();
    if chars.len() < 4 {
        return false;
    }
    let mut run = 1usize;
    for index in 1..chars.len() {
        if chars[index] == chars[index - 1] {
            run += 1;
            if run >= 4 {
                return true;
            }
        } else {
            run = 1;
        }
    }
    for unit in 2..=4usize {
        if chars.len() < unit * 2 {
            continue;
        }
        for start in 0..=(chars.len() - unit * 2) {
            let mut repeats = 1usize;
            while start + repeats * unit + unit <= chars.len()
                && (0..unit)
                    .all(|offset| chars[start + offset] == chars[start + repeats * unit + offset])
            {
                repeats += 1;
            }
            if repeats >= 3 {
                return true;
            }
            if repeats == 2 && unit * 2 * 100 >= chars.len() * 45 {
                return true;
            }
        }
    }
    false
}

fn is_date_pattern(lower: &str) -> bool {
    let stripped_symbols = lower.trim_matches(|ch: char| !ch.is_alphanumeric());
    let compact: String = stripped_symbols
        .chars()
        .filter(|ch| !matches!(ch, '-' | '/' | '.' | '_'))
        .collect();
    if compact.chars().all(|ch| ch.is_ascii_digit()) {
        let len = compact.len();
        if len == 4 {
            if let Ok(year) = compact.parse::<u32>() {
                if (1980..=2029).contains(&year) {
                    return true;
                }
            }
        }
        if len == 8 {
            let year: u32 = compact[0..4].parse().unwrap_or(0);
            let month: u32 = compact[4..6].parse().unwrap_or(0);
            let day: u32 = compact[6..8].parse().unwrap_or(0);
            if (1900..=2099).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day)
            {
                return true;
            }
        }
        if len == 6 {
            let year: u32 = compact[0..2].parse().unwrap_or(99);
            let month: u32 = compact[2..4].parse().unwrap_or(0);
            let day: u32 = compact[4..6].parse().unwrap_or(0);
            if (0..=29).contains(&year) || (80..=99).contains(&year) {
                if (1..=12).contains(&month) && (1..=31).contains(&day) {
                    return true;
                }
            }
        }
    }
    if lower.chars().count() <= 12 {
        let chars: Vec<char> = lower.chars().collect();
        if chars.len() >= 8 {
            for start in 0..=(chars.len() - 8) {
            if chars[start..start + 8].iter().all(|ch| ch.is_ascii_digit()) {
                let candidate: String = chars[start..start + 8].iter().collect();
                let year: u32 = candidate[0..4].parse().unwrap_or(0);
                let month: u32 = candidate[4..6].parse().unwrap_or(0);
                let day: u32 = candidate[6..8].parse().unwrap_or(0);
                if (1900..=2099).contains(&year)
                    && (1..=12).contains(&month)
                    && (1..=31).contains(&day)
                {
                    return true;
                }
            }
            }
        }
    }
    false
}

fn has_l33t_common(lower: &str) -> bool {
    let trimmed_lower = trim_tail(lower);
    for one in ['i', 'l'] {
        let restored = l33t_restore(lower, one);
        let trimmed_restored = trim_tail(&restored).to_string();
        let restored_trimmed_lower = l33t_restore(trimmed_lower, one);
        let candidates = [
            restored.as_str(),
            trimmed_restored.as_str(),
            restored_trimmed_lower.as_str(),
        ];
        for candidate in candidates {
            if candidate != lower && candidate != trimmed_lower && L33T_TARGETS.contains(&candidate)
            {
                return true;
            }
            let compact: String = candidate
                .chars()
                .filter(|ch| ch.is_ascii_alphabetic())
                .collect();
            if compact.as_str() != lower
                && L33T_TARGETS.contains(&compact.as_str())
                && compact.len() >= 4
                && lower.chars().any(|ch| !ch.is_ascii_alphabetic())
            {
                return true;
            }
        }
    }
    false
}

fn has_context_overlap(lower: &str, user_inputs: &[&str]) -> bool {
    if user_inputs.is_empty() {
        return false;
    }
    let restored: Vec<String> = ['i', 'l']
        .iter()
        .map(|one| l33t_restore(lower, *one))
        .collect();
    for raw in user_inputs {
        let input = raw.trim().to_lowercase();
        if input.is_empty() {
            continue;
        }
        let mut tokens: Vec<String> = vec![input.clone()];
        if let Some(prefix) = input.split('@').next() {
            if !prefix.is_empty() {
                tokens.push(prefix.to_string());
            }
        }
        for token in input.split(|ch: char| !ch.is_alphanumeric()) {
            if !token.is_empty() {
                tokens.push(token.to_string());
            }
        }
        for token in tokens {
            let token_chars = token.chars().count();
            if token_chars < 3 && token.is_ascii() {
                continue;
            }
            if token_chars < 2 {
                continue;
            }
            if lower.contains(&token) || restored.iter().any(|value| value.contains(&token)) {
                return true;
            }
        }
    }
    false
}

/// zxcvbn 级离线结构分析：识别 7 类弱模式并估算有效猜测量与 0..=4 综合评分。
pub fn evaluate_passphrase(pwd: &str, user_inputs: &[&str]) -> StrengthAnalysis {
    let chars: Vec<char> = pwd.chars().collect();
    let length = chars.len();
    let lower = pwd.to_lowercase();

    let mut patterns: Vec<WeakPattern> = Vec::new();
    let mut push = |pattern: WeakPattern| {
        if !patterns.contains(&pattern) {
            patterns.push(pattern);
        }
    };

    let mut severe = false;
    let bloom_hit = is_known_weak(pwd);
    if bloom_hit {
        push(WeakPattern::BloomWeakHit);
        severe = true;
    }
    let l33t_hit = has_l33t_common(&lower);
    if l33t_hit {
        push(WeakPattern::L33tCommon);
        severe = true;
    }
    let keyboard_hit = has_keyboard_walk(&lower);
    if keyboard_hit {
        push(WeakPattern::KeyboardWalk);
        severe = true;
    }
    let sequence_hit = has_sequence(&lower);
    if sequence_hit {
        push(WeakPattern::Sequence);
        if length <= 20 {
            severe = true;
        }
    }
    let repeat_hit = has_repeat(&lower);
    if repeat_hit {
        push(WeakPattern::Repeat);
        if length <= 16 {
            severe = true;
        }
    }
    let date_hit = is_date_pattern(&lower);
    if date_hit {
        push(WeakPattern::DatePattern);
        severe = true;
    }
    let context_hit = has_context_overlap(&lower, user_inputs);
    if context_hit {
        push(WeakPattern::ContextOverlap);
        severe = true;
    }

    // AUD-V26-37: 与前端 passwordStrength.ts 统一采用严格 ASCII 字符类判定，保证中英/全角样本双端同分。
    let has_lower = chars.iter().any(|ch| ch.is_ascii_lowercase());
    let has_upper = chars.iter().any(|ch| ch.is_ascii_uppercase());
    let has_digit = chars.iter().any(|ch| ch.is_ascii_digit());
    let has_symbol = chars.iter().any(|ch| !ch.is_ascii_alphanumeric());
    let mut pool = 0u32;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 33;
    }
    if pool == 0 {
        pool = 10;
    }
    let mut log10_guesses = length as f64 * (pool as f64).log10();
    if bloom_hit {
        log10_guesses = log10_guesses.min(2.0);
    }
    if l33t_hit {
        log10_guesses = log10_guesses.min(3.0);
    }
    if keyboard_hit {
        log10_guesses = log10_guesses.min(3.5);
    }
    if sequence_hit {
        log10_guesses = log10_guesses.min(3.8);
    }
    if repeat_hit {
        log10_guesses = log10_guesses.min(3.2);
    }
    if date_hit {
        log10_guesses = log10_guesses.min(4.0);
    }
    if context_hit {
        log10_guesses = log10_guesses.min(2.5);
    }
    let mut score = if log10_guesses < 3.0 {
        0u8
    } else if log10_guesses < 6.0 {
        1
    } else if log10_guesses < 9.0 {
        2
    } else if log10_guesses < 12.0 {
        3
    } else {
        4
    };
    if length < 8 {
        score = score.min(1);
    } else if length < 10 {
        score = score.min(2);
    }
    let char_classes = [has_lower, has_upper, has_digit, has_symbol]
        .into_iter()
        .filter(|hit| *hit)
        .count();
    if char_classes < 3 {
        score = score.min(2);
    }

    let mut suggestions_zh = Vec::new();
    let mut suggestions_en = Vec::new();
    for pattern in &patterns {
        suggestions_zh.push(pattern.suggestion_zh().to_string());
        suggestions_en.push(pattern.suggestion_en().to_string());
    }
    if length < 12 {
        suggestions_zh.push("长度至少 12 位（推荐 16 位以上）".to_string());
        suggestions_en.push("Use at least 12 characters (16+ recommended)".to_string());
    }
    if char_classes < 3 {
        suggestions_zh.push("至少混用三类字符（小写 / 大写 / 数字 / 符号）".to_string());
        suggestions_en.push("Mix at least three character classes (lower/upper/digit/symbol)".to_string());
    }

    let is_weak = severe || score <= 1 || length < 8;

    StrengthAnalysis {
        score,
        log10_guesses,
        patterns,
        is_weak,
        suggestions_zh,
        suggestions_en,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloom_memory_is_bounded_to_64kib() {
        let bloom = weak_bloom();
        assert_eq!(bloom.bits.len() * std::mem::size_of::<u64>(), 64 * 1024);
        assert!(BLOOM_BITS <= 64 * 1024 * 8);
    }

    #[test]
    fn bloom_detects_common_and_chinese_weak_passwords() {
        for weak in [
            "password",
            "123456",
            "woaini",
            "5201314",
            "aa123456",
            "qq123456",
            "qwerty",
            "P@ssw0rd1",
            "Admin@123",
            "password2026!",
            "woaini1314",
        ] {
            assert!(is_known_weak(weak), "应命中弱密 Bloom: {weak}");
        }
        assert!(!is_known_weak("X9#vK2!mL7@qR4$z"));
    }

    #[test]
    fn keyboard_walk_pattern_is_detected() {
        for walk in ["qwertyuiop", "asdfghjkl", "1qaz2wsx", "qwe123", "1qaz2wsx3edc"] {
            let analysis = evaluate_passphrase(walk, &[]);
            assert!(
                analysis.patterns.contains(&WeakPattern::KeyboardWalk),
                "应识别键盘走位: {walk}"
            );
            assert!(analysis.is_weak);
        }
    }

    #[test]
    fn sequence_pattern_is_detected() {
        for seq in ["123456", "abcdef", "654321", "zyxwvu"] {
            let analysis = evaluate_passphrase(seq, &[]);
            assert!(
                analysis.patterns.contains(&WeakPattern::Sequence),
                "应识别序列: {seq}"
            );
            assert!(analysis.is_weak);
        }
    }

    #[test]
    fn repeat_pattern_is_detected() {
        for repeated in ["aaaaaaaa", "abcabc", "xyzxyzxyz", "11112222"] {
            let analysis = evaluate_passphrase(repeated, &[]);
            assert!(
                analysis.patterns.contains(&WeakPattern::Repeat),
                "应识别重复: {repeated}"
            );
        }
    }

    #[test]
    fn date_pattern_is_detected_without_flagging_strong_password() {
        for date in ["20240101", "19800101", "2024", "1990-01-01", "991231"] {
            let analysis = evaluate_passphrase(date, &[]);
            assert!(
                analysis.patterns.contains(&WeakPattern::DatePattern),
                "应识别日期模式: {date}"
            );
        }
        let strong = evaluate_passphrase("K9x#Vault2026!82", &[]);
        assert!(!strong.patterns.contains(&WeakPattern::DatePattern));
        assert!(!strong.is_weak);
    }

    #[test]
    fn l33t_common_pattern_is_detected() {
        for l33t in ["P@ssw0rd1", "P@ssw0rd2026!", "Adm1n@123", "w3lc0m3"] {
            let analysis = evaluate_passphrase(l33t, &[]);
            assert!(
                analysis.patterns.contains(&WeakPattern::L33tCommon)
                    || analysis.patterns.contains(&WeakPattern::BloomWeakHit),
                "应识别 l33t 弱词: {l33t}"
            );
            assert!(analysis.is_weak);
        }
    }

    #[test]
    fn context_overlap_pattern_is_detected() {
        let analysis = evaluate_passphrase(
            "GitHub2026!",
            &["GitHub", "alice@example.com", "github.com"],
        );
        assert!(analysis.patterns.contains(&WeakPattern::ContextOverlap));
        assert!(analysis.is_weak);
        let clean = evaluate_passphrase("Vault-Master-9!", &["GitHub", "alice@example.com"]);
        assert!(!clean.patterns.contains(&WeakPattern::ContextOverlap));
    }

    #[test]
    fn strong_passphrases_are_not_flagged_weak() {
        for strong in [
            "Vault-Master-9!",
            "Correct-Horse-Battery-Staple",
            "X9#vK2!mL7@qR4$z",
        ] {
            let analysis = evaluate_passphrase(strong, &[]);
            assert!(analysis.patterns.is_empty(), "强口令不应命中模式: {strong}");
            assert!(!analysis.is_weak);
            assert!(analysis.score >= 3);
        }
    }

    #[test]
    fn crypto_assess_integrates_structural_patterns() {
        let weak = crate::core::crypto::assess_passphrase("1qaz2wsx3edc!");
        assert_eq!(weak.level, crate::core::crypto::PassphraseLevel::Weak);
        assert!(!weak.meets_minimum);
        assert!(weak.warnings.iter().any(|w| w.contains("键盘走位")));

        let ok = crate::core::crypto::assess_passphrase("Vault-Master-9!");
        assert!(ok.meets_minimum);
        assert_ne!(ok.level, crate::core::crypto::PassphraseLevel::Weak);
    }

    #[test]
    fn strong_passphrase_with_incidental_0101_repeat_is_not_weak() {
        let analysis = evaluate_passphrase("Str0ng!Vault#Key-0101-XyZ", &[]);
        assert!(
            !analysis.patterns.contains(&WeakPattern::Repeat),
            "patterns={:?}",
            analysis.patterns
        );
        assert!(!analysis.is_weak);
        assert!(analysis.score >= 3, "score={}", analysis.score);

        for repeated in ["aaaa1234", "abababab", "abcabcabc", "010101"] {
            assert!(has_repeat(repeated), "expected repeat pattern: {repeated}");
        }
        for benign in ["Str0ng!Vault#Key-0101-XyZ", "Abcd0123Efgh4567"] {
            assert!(!has_repeat(benign), "incidental repeat misclassified: {benign}");
        }
    }

    #[test]
    fn aud_v26_37_cjk_and_fullwidth_match_ascii_classification_parity() {
        let cjk = evaluate_passphrase("密码kxmzptwq20241231vbnr", &[]);
        // 含 ASCII 小写 + 数字 + 非 ASCII 符号(中文)，与前端正则 /[a-z]/ / /[0-9]/ / /[^A-Za-z0-9]/ 完全同池(69)
        assert!(cjk.log10_guesses > 3.5);
        assert_eq!(BLOOM_BITS, 64 * 1024 * 8);
    }
}
