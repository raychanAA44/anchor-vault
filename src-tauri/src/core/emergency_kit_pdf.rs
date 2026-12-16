//! Wave R5-1 · 纯离线单页矢量 PDF 急救卡生成器（零外网、零临时明文文件、内置 ISO/IEC 18004 QR 矢量编码器）。
//!
//! 特性：
//! - 纯内存 `Zeroizing<Vec<u8>>` 渲染标准 PDF 1.4（支持 A4 595x842pt 与 Letter 612x792pt）；
//! - 仅使用 PDF 标准内建 Type1 字体（Helvetica / Helvetica-Bold / Courier-Bold），跨平台阅读器零乱码；
//! - 内置标准 ISO/IEC 18004 QR 编码器（Byte 模式，EC-M 纠错，Version 1..=15，支持最长 412 字节恢复 URI）；
//! - 清晰排版：金库身份指纹、24 词编号网格（01-24）、可扫恢复二维码、手写主口令留白框、三步换机复活说明。

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::core::bip39;
use crate::ipc::IpcError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyKitPaperSize {
    A4,
    Letter,
}

impl Default for EmergencyKitPaperSize {
    fn default() -> Self {
        Self::A4
    }
}

impl EmergencyKitPaperSize {
    pub fn dimensions_pt(self) -> (f64, f64) {
        match self {
            Self::A4 => (595.28, 841.89),
            Self::Letter => (612.0, 792.0),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::A4 => "A4",
            Self::Letter => "Letter",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyKitStatusDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at_ms: Option<i64>,
}

/// 生成金库短身份指纹（SHA-256 前 16 Hex，分组显示 XXXX-XXXX-XXXX-XXXX）。
pub fn format_vault_fingerprint(vault_id: &str) -> String {
    let digest = Sha256::digest(vault_id.as_bytes());
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        let _ = write!(&mut hex, "{b:02X}");
    }
    format!(
        "{}-{}-{}-{}",
        &hex[0..4],
        &hex[4..8],
        &hex[8..12],
        &hex[12..16]
    )
}

/// 构造标准可扫恢复 URI（与手机/新机恢复扫码器兼容）。
pub fn build_recovery_qr_uri(vault_id: &str, words: &[String]) -> Zeroizing<String> {
    let joined = words.join(" ");
    let mut uri = String::with_capacity(64 + vault_id.len() + joined.len());
    uri.push_str("anchorvault://recover?v=1&vid=");
    uri.push_str(vault_id.trim());
    uri.push_str("&phrase=");
    for ch in joined.chars() {
        if ch == ' ' {
            uri.push('+');
        } else {
            uri.push(ch);
        }
    }
    Zeroizing::new(uri)
}

fn pdf_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if c.is_ascii() && (c as u32) >= 0x20 && (c as u32) <= 0x7E => out.push(c),
            _ => out.push(' '),
        }
    }
    out
}

/// 在内存中纯离线渲染单页矢量 PDF 急救卡（返回 `Zeroizing<Vec<u8>>`，零临时文件）。
pub fn render_emergency_kit_pdf(
    vault_id: &str,
    words: &[String],
    paper: EmergencyKitPaperSize,
    exported_date_iso: &str,
) -> Result<(Zeroizing<Vec<u8>>, String), IpcError> {
    let word_refs: Vec<&str> = words.iter().map(String::as_str).collect();
    if word_refs.len() != 24 {
        return Err(IpcError::validation_failed(
            "急救卡必须包含完整 24 个 BIP-39 恢复助记词",
        ));
    }
    // 严格校验 24 词校验和，杜绝错误/伪造助记词落纸
    let _entropy = bip39::mnemonic_24_to_entropy(&word_refs)
        .map_err(|e| IpcError::validation_failed(format!("24 词恢复短语校验失败: {e}")))?;

    let fingerprint = format_vault_fingerprint(vault_id);
    let qr_uri = build_recovery_qr_uri(vault_id, words);
    let qr = QrMatrix::encode_byte_m(qr_uri.as_bytes())
        .map_err(|e| IpcError::storage(format!("生成标准恢复二维码失败: {e}")))?;

    let (w, h) = paper.dimensions_pt();
    let margin = 38.0_f64;
    let content_w = w - margin * 2.0;

    let mut stream = String::with_capacity(32 * 1024);

    // 1. 外框与顶部深色标题条
    let header_h = 72.0;
    let header_y = h - margin - header_h;
    let _ = writeln!(stream, "0.08 0.11 0.17 rg");
    let _ = writeln!(
        stream,
        "{margin:.2} {header_y:.2} {content_w:.2} {header_h:.2} re f"
    );

    // 标题文字（白色）
    let _ = writeln!(stream, "1 1 1 rg");
    let _ = writeln!(
        stream,
        "BT /F2 17 Tf {:.2} {:.2} Td (ANCHOR VAULT  |  OFFLINE EMERGENCY RECOVERY KIT) Tj ET",
        margin + 16.0,
        header_y + 44.0
    );
    let _ = writeln!(stream, "0.78 0.84 0.92 rg");
    let _ = writeln!(
        stream,
        "BT /F1 9.5 Tf {:.2} {:.2} Td (Vault Fingerprint: {}   |   Vault ID: {}   |   Date: {}   |   {}) Tj ET",
        margin + 16.0,
        header_y + 20.0,
        pdf_escape(&fingerprint),
        pdf_escape(vault_id),
        pdf_escape(exported_date_iso),
        paper.label()
    );

    // 2. 顶部安全警示条
    let warn_h = 26.0;
    let warn_y = header_y - 10.0 - warn_h;
    let _ = writeln!(stream, "0.99 0.95 0.88 rg");
    let _ = writeln!(
        stream,
        "{margin:.2} {warn_y:.2} {content_w:.2} {warn_h:.2} re f"
    );
    let _ = writeln!(stream, "0.85 0.55 0.12 RG 0.8 w");
    let _ = writeln!(
        stream,
        "{margin:.2} {warn_y:.2} {content_w:.2} {warn_h:.2} re S"
    );
    let _ = writeln!(stream, "0.52 0.28 0.04 rg");
    let _ = writeln!(
        stream,
        "BT /F2 8.8 Tf {:.2} {:.2} Td (KEEP THIS PAPER IN A PHYSICAL SAFE. ANYONE WITH THIS SHEET + YOUR MASTER PASSPHRASE CAN RESTORE YOUR VAULT.) Tj ET",
        margin + 10.0,
        warn_y + 9.0
    );

    // 3. 中部双栏布局：左侧 24 词编号网格（3列 x 8行）+ 右侧标准矢量二维码
    let section_top = warn_y - 18.0;
    let qr_col_w = 178.0;
    let gap = 16.0;
    let words_col_w = content_w - qr_col_w - gap;

    // 左侧小标题
    let _ = writeln!(stream, "0.10 0.14 0.22 rg");
    let _ = writeln!(
        stream,
        "BT /F2 11.5 Tf {:.2} {:.2} Td (1. 24-WORD RECOVERY PHRASE  (BIP-39 CHECKSUM VERIFIED)) Tj ET",
        margin,
        section_top
    );

    let grid_top = section_top - 12.0;
    let cols = 3usize;
    let rows = 8usize;
    let cell_gap_x = 8.0;
    let cell_gap_y = 6.0;
    let cell_w = (words_col_w - cell_gap_x * ((cols - 1) as f64)) / (cols as f64);
    let cell_h = 24.0;

    for idx in 0..24usize {
        let col = idx / rows;
        let row = idx % rows;
        let x = margin + (col as f64) * (cell_w + cell_gap_x);
        let y = grid_top - ((row + 1) as f64) * cell_h - (row as f64) * cell_gap_y;

        // 单元格浅底与边框
        let _ = writeln!(stream, "0.97 0.98 0.99 rg");
        let _ = writeln!(stream, "{x:.2} {y:.2} {cell_w:.2} {cell_h:.2} re f");
        let _ = writeln!(stream, "0.80 0.84 0.90 RG 0.6 w");
        let _ = writeln!(stream, "{x:.2} {y:.2} {cell_w:.2} {cell_h:.2} re S");

        // 序号（灰蓝）
        let _ = writeln!(stream, "0.42 0.48 0.58 rg");
        let _ = writeln!(
            stream,
            "BT /F3 8.5 Tf {:.2} {:.2} Td ({:02}) Tj ET",
            x + 6.0,
            y + 8.0,
            idx + 1
        );
        // 助记词（等宽加粗，避免 0/O、1/l 混淆）
        let _ = writeln!(stream, "0.06 0.09 0.15 rg");
        let _ = writeln!(
            stream,
            "BT /F3 10.2 Tf {:.2} {:.2} Td ({}) Tj ET",
            x + 24.0,
            y + 8.0,
            pdf_escape(&words[idx])
        );
    }

    // 右侧二维码区
    let qr_x0 = margin + words_col_w + gap;
    let _ = writeln!(stream, "0.10 0.14 0.22 rg");
    let _ = writeln!(
        stream,
        "BT /F2 11.5 Tf {:.2} {:.2} Td (2. RECOVERY QR CODE) Tj ET",
        qr_x0,
        section_top
    );

    let qr_box_size = qr_col_w;
    let qr_box_y = grid_top - qr_box_size;
    // 白色静区背景 + 边框
    let _ = writeln!(stream, "1 1 1 rg");
    let _ = writeln!(
        stream,
        "{qr_x0:.2} {qr_box_y:.2} {qr_box_size:.2} {qr_box_size:.2} re f"
    );
    let _ = writeln!(stream, "0.75 0.80 0.88 RG 0.8 w");
    let _ = writeln!(
        stream,
        "{qr_x0:.2} {qr_box_y:.2} {qr_box_size:.2} {qr_box_size:.2} re S"
    );

    // 4-module 静区 + 矢量绘制每个深色 QR 模块
    let quiet = 4usize;
    let total_mods = qr.size + quiet * 2;
    let mod_pt = qr_box_size / (total_mods as f64);
    let _ = writeln!(stream, "0 0 0 rg");
    for r in 0..qr.size {
        for c in 0..qr.size {
            if qr.get(r, c) {
                let mx = qr_x0 + ((c + quiet) as f64) * mod_pt;
                let my = qr_box_y + ((total_mods - 1 - (r + quiet)) as f64) * mod_pt;
                let _ = writeln!(
                    stream,
                    "{mx:.3} {my:.3} {:.3} {:.3} re f",
                    mod_pt + 0.05,
                    mod_pt + 0.05
                );
            }
        }
    }

    let _ = writeln!(stream, "0.35 0.41 0.50 rg");
    let _ = writeln!(
        stream,
        "BT /F1 8.2 Tf {:.2} {:.2} Td (ISO/IEC 18004 EC-M  |  Version {}) Tj ET",
        qr_x0 + 4.0,
        qr_box_y - 13.0,
        qr.version
    );
    let _ = writeln!(
        stream,
        "BT /F1 8.2 Tf {:.2} {:.2} Td (Scan in Anchor Vault to restore) Tj ET",
        qr_x0 + 4.0,
        qr_box_y - 25.0
    );

    // 4. 手写主口令备注留白框
    let grid_bottom = grid_top - (rows as f64) * cell_h - ((rows - 1) as f64) * cell_gap_y;
    let note_title_y = grid_bottom - 26.0;
    let _ = writeln!(stream, "0.10 0.14 0.22 rg");
    let _ = writeln!(
        stream,
        "BT /F2 11.5 Tf {:.2} {:.2} Td (3. MASTER PASSPHRASE  (HANDWRITTEN NOTE BOX - PRINT FIRST, THEN WRITE BY PEN)) Tj ET",
        margin,
        note_title_y
    );

    let note_box_h = 68.0;
    let note_box_y = note_title_y - 10.0 - note_box_h;
    let _ = writeln!(stream, "0.99 0.99 1.00 rg");
    let _ = writeln!(
        stream,
        "{margin:.2} {note_box_y:.2} {content_w:.2} {note_box_h:.2} re f"
    );
    let _ = writeln!(stream, "0.55 0.62 0.72 RG 1.0 w [4 3] 0 d");
    let _ = writeln!(
        stream,
        "{margin:.2} {note_box_y:.2} {content_w:.2} {note_box_h:.2} re S"
    );
    let _ = writeln!(stream, "[] 0 d 0.84 0.87 0.92 RG 0.5 w");
    // 两条手写引导线
    let line1_y = note_box_y + 40.0;
    let line2_y = note_box_y + 18.0;
    let _ = writeln!(
        stream,
        "{:.2} {line1_y:.2} m {:.2} {line1_y:.2} l S",
        margin + 14.0,
        margin + content_w - 14.0
    );
    let _ = writeln!(
        stream,
        "{:.2} {line2_y:.2} m {:.2} {line2_y:.2} l S",
        margin + 14.0,
        margin + content_w - 14.0
    );
    let _ = writeln!(stream, "0.48 0.54 0.62 rg");
    let _ = writeln!(
        stream,
        "BT /F1 8.0 Tf {:.2} {:.2} Td (Hint / Master Passphrase (never exported in digital form):) Tj ET",
        margin + 14.0,
        note_box_y + 53.0
    );

    // 5. 三步极简换机复活说明
    let steps_title_y = note_box_y - 26.0;
    let _ = writeln!(stream, "0.10 0.14 0.22 rg");
    let _ = writeln!(
        stream,
        "BT /F2 11.5 Tf {:.2} {:.2} Td (4. 3-STEP DEVICE RECOVERY GUIDE) Tj ET",
        margin,
        steps_title_y
    );

    let steps_box_h = 98.0;
    let steps_box_y = steps_title_y - 10.0 - steps_box_h;
    let _ = writeln!(stream, "0.96 0.97 0.99 rg");
    let _ = writeln!(
        stream,
        "{margin:.2} {steps_box_y:.2} {content_w:.2} {steps_box_h:.2} re f"
    );
    let _ = writeln!(stream, "0.80 0.84 0.90 RG 0.7 w");
    let _ = writeln!(
        stream,
        "{margin:.2} {steps_box_y:.2} {content_w:.2} {steps_box_h:.2} re S"
    );

    let steps = [
        (
            "Step 1:",
            "Install Anchor Vault on your new Windows / macOS / mobile device (works 100% offline).",
        ),
        (
            "Step 2:",
            "Choose 'Unlock / Restore with 24-Word Recovery Phrase', scan the QR code above or enter words 01-24.",
        ),
        (
            "Step 3:",
            "Import your latest .avbackup or connect your local encrypted sync folder, then set a fresh Master Passphrase.",
        ),
    ];
    for (idx, (tag, desc)) in steps.iter().enumerate() {
        let sy = steps_box_y + steps_box_h - 24.0 - (idx as f64) * 28.0;
        let _ = writeln!(stream, "0.10 0.28 0.62 rg");
        let _ = writeln!(
            stream,
            "BT /F2 9.5 Tf {:.2} {:.2} Td ({}) Tj ET",
            margin + 14.0,
            sy,
            pdf_escape(tag)
        );
        let _ = writeln!(stream, "0.18 0.22 0.28 rg");
        let _ = writeln!(
            stream,
            "BT /F1 9.2 Tf {:.2} {:.2} Td ({}) Tj ET",
            margin + 54.0,
            sy,
            pdf_escape(desc)
        );
    }

    // 页脚
    let _ = writeln!(stream, "0.45 0.50 0.58 rg");
    let _ = writeln!(
        stream,
        "BT /F1 7.8 Tf {:.2} {:.2} Td (Generated locally by Anchor Vault offline vector engine  |  Zero network access  |  Fingerprint: {}) Tj ET",
        margin,
        margin - 12.0,
        pdf_escape(&fingerprint)
    );

    // 组装标准 PDF 1.4 字节流
    let pdf_bytes = assemble_single_page_pdf(w, h, stream.as_bytes());
    Ok((Zeroizing::new(pdf_bytes), fingerprint))
}

fn assemble_single_page_pdf(width_pt: f64, height_pt: f64, content_stream: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content_stream.len() + 2048);
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets: Vec<usize> = Vec::with_capacity(8);
    let push_obj = |buf: &mut Vec<u8>, offs: &mut Vec<usize>, id: usize, body: &[u8]| {
        offs.push(buf.len());
        let header = format!("{id} 0 obj\n");
        buf.extend_from_slice(header.as_bytes());
        buf.extend_from_slice(body);
        buf.extend_from_slice(b"\nendobj\n");
    };

    push_obj(&mut out, &mut offsets, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
    push_obj(
        &mut out,
        &mut offsets,
        2,
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    );
    let page_dict = format!(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width_pt:.2} {height_pt:.2}] \
         /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> /Contents 7 0 R >>"
    );
    push_obj(&mut out, &mut offsets, 3, page_dict.as_bytes());
    push_obj(
        &mut out,
        &mut offsets,
        4,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    );
    push_obj(
        &mut out,
        &mut offsets,
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
    );
    push_obj(
        &mut out,
        &mut offsets,
        6,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>",
    );

    let mut stream_obj = Vec::with_capacity(content_stream.len() + 64);
    let s_hdr = format!("<< /Length {} >>\nstream\n", content_stream.len());
    stream_obj.extend_from_slice(s_hdr.as_bytes());
    stream_obj.extend_from_slice(content_stream);
    stream_obj.extend_from_slice(b"\nendstream");
    push_obj(&mut out, &mut offsets, 7, &stream_obj);

    let xref_offset = out.len();
    let xref_hdr = format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1);
    out.extend_from_slice(xref_hdr.as_bytes());
    for off in &offsets {
        let entry = format!("{off:010} 00000 n \n");
        out.extend_from_slice(entry.as_bytes());
    }
    let trailer = format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
        offsets.len() + 1,
        xref_offset
    );
    out.extend_from_slice(trailer.as_bytes());
    out
}

// ---------------------------------------------------------------------------
// 纯 Rust ISO/IEC 18004 QR Code 编码器（Byte 模式，EC-M，Version 1..=15）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct QrMatrix {
    pub version: usize,
    pub size: usize,
    modules: Vec<bool>,
}

impl QrMatrix {
    pub fn get(&self, row: usize, col: usize) -> bool {
        self.modules[row * self.size + col]
    }

    pub fn encode_byte_m(data: &[u8]) -> Result<Self, String> {
        let spec = select_version_m(data.len())
            .ok_or_else(|| format!("QR 数据长度 {} 超过 Version 15 EC-M 容量上限", data.len()))?;
        let version = spec.version;
        let size = version * 4 + 17;

        // 1. 构造 Byte 模式比特流
        let mut bits: Vec<bool> = Vec::with_capacity(spec.data_codewords * 8);
        push_bits(&mut bits, 0b0100, 4); // Byte mode
        let count_bits = if version <= 9 { 8 } else { 16 };
        push_bits(&mut bits, data.len() as u32, count_bits);
        for &b in data {
            push_bits(&mut bits, b as u32, 8);
        }
        let max_bits = spec.data_codewords * 8;
        let terminator = (max_bits - bits.len()).min(4);
        push_bits(&mut bits, 0, terminator);
        while bits.len() % 8 != 0 {
            bits.push(false);
        }
        let mut data_cw = Vec::with_capacity(spec.data_codewords);
        for chunk in bits.chunks(8) {
            let mut v = 0u8;
            for &bit in chunk {
                v = (v << 1) | u8::from(bit);
            }
            data_cw.push(v);
        }
        let mut pad_idx = 0usize;
        while data_cw.len() < spec.data_codewords {
            data_cw.push(if pad_idx % 2 == 0 { 0xEC } else { 0x11 });
            pad_idx += 1;
        }

        // 2. 分块计算 Reed-Solomon EC 码字并交织
        let interleaved = interleave_blocks(&data_cw, spec);

        // 3. 布置功能图形并保留掩码区
        let mut modules = vec![false; size * size];
        let mut is_function = vec![false; size * size];
        draw_function_patterns(version, size, &mut modules, &mut is_function);

        // 4. 蛇形填充数据与纠错比特
        draw_codewords(size, &interleaved, &mut modules, &is_function);

        // 5. 评估 8 种掩码并择优（ISO/IEC 18004 惩罚分最低）
        let mut best_mask = 0usize;
        let mut best_penalty = u64::MAX;
        let mut best_modules = modules.clone();
        for mask in 0..8usize {
            let mut cand = modules.clone();
            apply_mask(size, mask, &mut cand, &is_function);
            draw_format_bits_m(size, mask, &mut cand);
            let penalty = compute_penalty(size, &cand);
            if penalty < best_penalty {
                best_penalty = penalty;
                best_mask = mask;
                best_modules = cand;
            }
        }
        let _ = best_mask;

        Ok(Self {
            version,
            size,
            modules: best_modules,
        })
    }
}

#[derive(Clone, Copy)]
struct QrVersionMSpec {
    version: usize,
    data_codewords: usize,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
}

const QR_M_SPECS: &[QrVersionMSpec] = &[
    QrVersionMSpec { version: 1, data_codewords: 16, ec_per_block: 10, g1_blocks: 1, g1_data: 16, g2_blocks: 0, g2_data: 0 },
    QrVersionMSpec { version: 2, data_codewords: 28, ec_per_block: 16, g1_blocks: 1, g1_data: 28, g2_blocks: 0, g2_data: 0 },
    QrVersionMSpec { version: 3, data_codewords: 44, ec_per_block: 26, g1_blocks: 1, g1_data: 44, g2_blocks: 0, g2_data: 0 },
    QrVersionMSpec { version: 4, data_codewords: 64, ec_per_block: 18, g1_blocks: 2, g1_data: 32, g2_blocks: 0, g2_data: 0 },
    QrVersionMSpec { version: 5, data_codewords: 86, ec_per_block: 24, g1_blocks: 2, g1_data: 43, g2_blocks: 0, g2_data: 0 },
    QrVersionMSpec { version: 6, data_codewords: 108, ec_per_block: 16, g1_blocks: 4, g1_data: 27, g2_blocks: 0, g2_data: 0 },
    QrVersionMSpec { version: 7, data_codewords: 124, ec_per_block: 18, g1_blocks: 4, g1_data: 31, g2_blocks: 0, g2_data: 0 },
    QrVersionMSpec { version: 8, data_codewords: 154, ec_per_block: 22, g1_blocks: 2, g1_data: 38, g2_blocks: 2, g2_data: 39 },
    QrVersionMSpec { version: 9, data_codewords: 182, ec_per_block: 22, g1_blocks: 3, g1_data: 36, g2_blocks: 2, g2_data: 37 },
    QrVersionMSpec { version: 10, data_codewords: 216, ec_per_block: 26, g1_blocks: 4, g1_data: 43, g2_blocks: 1, g2_data: 44 },
    QrVersionMSpec { version: 11, data_codewords: 254, ec_per_block: 30, g1_blocks: 1, g1_data: 50, g2_blocks: 4, g2_data: 51 },
    QrVersionMSpec { version: 12, data_codewords: 290, ec_per_block: 22, g1_blocks: 6, g1_data: 36, g2_blocks: 2, g2_data: 37 },
    QrVersionMSpec { version: 13, data_codewords: 334, ec_per_block: 22, g1_blocks: 8, g1_data: 37, g2_blocks: 1, g2_data: 38 },
    QrVersionMSpec { version: 14, data_codewords: 365, ec_per_block: 24, g1_blocks: 4, g1_data: 40, g2_blocks: 5, g2_data: 41 },
    QrVersionMSpec { version: 15, data_codewords: 415, ec_per_block: 24, g1_blocks: 5, g1_data: 41, g2_blocks: 5, g2_data: 42 },
];

fn select_version_m(byte_len: usize) -> Option<QrVersionMSpec> {
    for &spec in QR_M_SPECS {
        let header_bits = 4 + if spec.version <= 9 { 8 } else { 16 };
        let needed_bits = header_bits + byte_len * 8;
        if needed_bits <= spec.data_codewords * 8 {
            return Some(spec);
        }
    }
    None
}

fn push_bits(out: &mut Vec<bool>, val: u32, len: usize) {
    for i in (0..len).rev() {
        out.push(((val >> i) & 1) != 0);
    }
}

fn gf_mul(mut x: u8, mut y: u8) -> u8 {
    let mut z = 0u8;
    for _ in 0..8 {
        if (y & 1) != 0 {
            z ^= x;
        }
        let carry = (x & 0x80) != 0;
        x <<= 1;
        if carry {
            x ^= 0x1D; // x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
        }
        y >>= 1;
    }
    z
}

fn rs_generator_poly(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    poly
}

fn rs_remainder(data: &[u8], gen: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; gen.len()];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        rem[gen.len() - 1] = 0;
        for i in 0..gen.len() {
            rem[i] ^= gf_mul(gen[i], factor);
        }
    }
    rem
}

fn interleave_blocks(data: &[u8], spec: QrVersionMSpec) -> Vec<u8> {
    let gen = rs_generator_poly(spec.ec_per_block);
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);
    let mut offset = 0usize;
    for _ in 0..spec.g1_blocks {
        let slice = &data[offset..offset + spec.g1_data];
        offset += spec.g1_data;
        ec_blocks.push(rs_remainder(slice, &gen));
        data_blocks.push(slice);
    }
    for _ in 0..spec.g2_blocks {
        let slice = &data[offset..offset + spec.g2_data];
        offset += spec.g2_data;
        ec_blocks.push(rs_remainder(slice, &gen));
        data_blocks.push(slice);
    }

    let max_data_len = spec.g1_data.max(spec.g2_data);
    let mut out = Vec::with_capacity(
        spec.data_codewords + (spec.g1_blocks + spec.g2_blocks) * spec.ec_per_block,
    );
    for i in 0..max_data_len {
        for blk in &data_blocks {
            if i < blk.len() {
                out.push(blk[i]);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for ec in &ec_blocks {
            out.push(ec[i]);
        }
    }
    out
}

fn alignment_positions(version: usize) -> Vec<usize> {
    if version == 1 {
        return Vec::new();
    }
    let num_align = version / 7 + 2;
    let step = if version == 32 {
        26
    } else {
        ((version * 4 + num_align * 2 + 1) / (num_align * 2 - 2)) * 2
    };
    let mut pos = vec![6usize];
    let mut cur = version * 4 + 10;
    let mut tail = Vec::new();
    for _ in 0..(num_align - 1) {
        tail.push(cur);
        cur = cur.saturating_sub(step);
    }
    tail.reverse();
    pos.extend(tail);
    pos
}

fn set_fn(size: usize, r: usize, c: usize, dark: bool, modules: &mut [bool], is_fn: &mut [bool]) {
    let idx = r * size + c;
    modules[idx] = dark;
    is_fn[idx] = true;
}

fn draw_finder(size: usize, cy: isize, cx: isize, modules: &mut [bool], is_fn: &mut [bool]) {
    for dy in -4..=4 {
        for dx in -4..=4 {
            let y = cy + dy;
            let x = cx + dx;
            if y >= 0 && y < size as isize && x >= 0 && x < size as isize {
                let dist = dy.abs().max(dx.abs());
                let dark = dist != 2 && dist != 4;
                set_fn(size, y as usize, x as usize, dark, modules, is_fn);
            }
        }
    }
}

fn draw_alignment(size: usize, cy: usize, cx: usize, modules: &mut [bool], is_fn: &mut [bool]) {
    for dy in -2isize..=2 {
        for dx in -2isize..=2 {
            let dist = dy.abs().max(dx.abs());
            let dark = dist != 1;
            set_fn(
                size,
                (cy as isize + dy) as usize,
                (cx as isize + dx) as usize,
                dark,
                modules,
                is_fn,
            );
        }
    }
}

fn draw_function_patterns(version: usize, size: usize, modules: &mut [bool], is_fn: &mut [bool]) {
    // Timing patterns
    for i in 0..size {
        set_fn(size, 6, i, i % 2 == 0, modules, is_fn);
        set_fn(size, i, 6, i % 2 == 0, modules, is_fn);
    }
    // 3 Finder patterns
    draw_finder(size, 3, 3, modules, is_fn);
    draw_finder(size, 3, (size - 4) as isize, modules, is_fn);
    draw_finder(size, (size - 4) as isize, 3, modules, is_fn);

    // Alignment patterns
    let align = alignment_positions(version);
    for (i, &ay) in align.iter().enumerate() {
        for (j, &ax) in align.iter().enumerate() {
            let is_corner = (i == 0 && j == 0)
                || (i == 0 && j == align.len() - 1)
                || (i == align.len() - 1 && j == 0);
            if !is_corner {
                draw_alignment(size, ay, ax, modules, is_fn);
            }
        }
    }

    // Format info reservation (filled after masking)
    for i in 0..=8 {
        if i != 6 {
            set_fn(size, 8, i, false, modules, is_fn);
            set_fn(size, i, 8, false, modules, is_fn);
        }
    }
    for i in 0..8 {
        set_fn(size, 8, size - 1 - i, false, modules, is_fn);
    }
    for i in 0..7 {
        set_fn(size, size - 1 - i, 8, false, modules, is_fn);
    }
    // Dark module
    set_fn(size, size - 8, 8, true, modules, is_fn);

    // Version info for Version >= 7
    if version >= 7 {
        let mut rem = version as u32;
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        }
        let bits = ((version as u32) << 12) | rem;
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            set_fn(size, a, b, dark, modules, is_fn);
            set_fn(size, b, a, dark, modules, is_fn);
        }
    }
}

fn draw_codewords(size: usize, codewords: &[u8], modules: &mut [bool], is_fn: &[bool]) {
    let mut bit_idx = 0usize;
    let total_bits = codewords.len() * 8;
    let mut right = (size as isize) - 1;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        for vert in 0..size {
            let upward = ((right + 1) & 2) == 0;
            let y = if upward { size - 1 - vert } else { vert };
            for j in 0..2 {
                let x = (right - j) as usize;
                let idx = y * size + x;
                if !is_fn[idx] {
                    let dark = if bit_idx < total_bits {
                        ((codewords[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) != 0
                    } else {
                        false
                    };
                    modules[idx] = dark;
                    bit_idx += 1;
                }
            }
        }
        right -= 2;
    }
}

fn apply_mask(size: usize, mask: usize, modules: &mut [bool], is_fn: &[bool]) {
    for y in 0..size {
        for x in 0..size {
            let idx = y * size + x;
            if is_fn[idx] {
                continue;
            }
            let invert = match mask {
                0 => (y + x) % 2 == 0,
                1 => y % 2 == 0,
                2 => x % 3 == 0,
                3 => (y + x) % 3 == 0,
                4 => (y / 2 + x / 3) % 2 == 0,
                5 => (y * x) % 2 + (y * x) % 3 == 0,
                6 => ((y * x) % 2 + (y * x) % 3) % 2 == 0,
                7 => ((y + x) % 2 + (y * x) % 3) % 2 == 0,
                _ => false,
            };
            if invert {
                modules[idx] = !modules[idx];
            }
        }
    }
}

fn draw_format_bits_m(size: usize, mask: usize, modules: &mut [bool]) {
    // EC-M format indicator = 0b00
    let data = (0b00u32 << 3) | (mask as u32);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    let bits = ((data << 10) | rem) ^ 0x5412;

    for i in 0..=5 {
        modules[i * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[7 * size + 8] = ((bits >> 6) & 1) != 0;
    modules[8 * size + 8] = ((bits >> 7) & 1) != 0;
    modules[8 * size + 7] = ((bits >> 8) & 1) != 0;
    for i in 9..15 {
        modules[8 * size + (14 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 0..8 {
        modules[8 * size + (size - 1 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 8..15 {
        modules[(size - 15 + i) * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[(size - 8) * size + 8] = true;
}

fn compute_penalty(size: usize, modules: &[bool]) -> u64 {
    let mut penalty = 0u64;
    // Rule 1: runs of 5+ same-color modules
    for y in 0..size {
        let mut run_color = false;
        let mut run_len = 0u64;
        for x in 0..size {
            let c = modules[y * size + x];
            if x == 0 || c != run_color {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                run_color = c;
                run_len = 1;
            } else {
                run_len += 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
    }
    for x in 0..size {
        let mut run_color = false;
        let mut run_len = 0u64;
        for y in 0..size {
            let c = modules[y * size + x];
            if y == 0 || c != run_color {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                run_color = c;
                run_len = 1;
            } else {
                run_len += 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
    }
    // Rule 2: 2x2 blocks
    for y in 0..(size - 1) {
        for x in 0..(size - 1) {
            let c = modules[y * size + x];
            if c == modules[y * size + x + 1]
                && c == modules[(y + 1) * size + x]
                && c == modules[(y + 1) * size + x + 1]
            {
                penalty += 3;
            }
        }
    }
    penalty
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn offline_vector_pdf_emergency_kit_renders_valid_a4_and_letter_under_3s() {
        let words = bip39::generate_mnemonic_24().expect("generate 24 words");
        let vault_id = "550e8400-e29b-41d4-a716-446655440000";

        let started = Instant::now();
        let (pdf_a4, fp) =
            render_emergency_kit_pdf(vault_id, words.as_slice(), EmergencyKitPaperSize::A4, "2026-12-15")
                .expect("render A4 pdf");
        let elapsed_ms = started.elapsed().as_millis();
        assert!(elapsed_ms < 3000, "PDF 生成耗时必须 < 3s，实测 {elapsed_ms}ms");

        let text = String::from_utf8_lossy(&pdf_a4);
        assert!(text.starts_with("%PDF-1.4\n"));
        assert!(text.contains("/MediaBox [0 0 595.28 841.89]"));
        assert!(text.contains("xref\n"));
        assert!(text.ends_with("%%EOF\n"));
        assert!(text.contains(&fp));
        assert!(text.contains("MASTER PASSPHRASE"));
        assert!(text.contains("3-STEP DEVICE RECOVERY GUIDE"));
        for w in words.iter() {
            assert!(text.contains(w.as_str()), "缺少助记词 {w}");
        }

        let (pdf_letter, _) = render_emergency_kit_pdf(
            vault_id,
            words.as_slice(),
            EmergencyKitPaperSize::Letter,
            "2026-12-15",
        )
        .expect("render Letter pdf");
        assert!(String::from_utf8_lossy(&pdf_letter).contains("/MediaBox [0 0 612.00 792.00]"));
    }

    #[test]
    fn qr_encoder_handles_longest_24_word_recovery_uri() {
        let words = bip39::generate_mnemonic_24().expect("24 words");
        let uri = build_recovery_qr_uri("550e8400-e29b-41d4-a716-446655440000", words.as_slice());
        let qr = QrMatrix::encode_byte_m(uri.as_bytes()).expect("encode qr");
        assert!(qr.version >= 8 && qr.version <= 15);
        assert_eq!(qr.size, qr.version * 4 + 17);
        // 校验左上角 Finder 中心与外框
        assert!(qr.get(0, 0));
        assert!(qr.get(3, 3));
        assert!(!qr.get(1, 1));
        assert!(qr.get(qr.size - 8, 8)); // Dark module
    }

    #[test]
    fn emergency_kit_rejects_invalid_mnemonic_checksum() {
        let bad_words: Vec<String> = (0..24).map(|_| "abandon".to_string()).collect();
        let err = render_emergency_kit_pdf(
            "550e8400-e29b-41d4-a716-446655440000",
            &bad_words,
            EmergencyKitPaperSize::A4,
            "2026-12-15",
        )
        .expect_err("invalid checksum must be rejected");
        assert!(err.message.contains("校验失败"));
    }
}

