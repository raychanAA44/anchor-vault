//! 本地证件隐私工具箱（纯 Rust 离线原语，零外部图像/网络依赖）。
//!
//! 1. 像素级 EXIF/GPS 擦除：JPEG 段剥离器（剔除全部 APPn / COM，仅保留
//!    SOI / DQT / DHT / SOF* / DRI / SOS+熵编码数据 / EOI）与 PNG 隐私块剥离器
//!    （仅保留 IHDR / PLTE / IDAT / IEND / tRNS，剔除 eXIf / tEXt / zTXt / iTXt / tIME 等）；
//! 2. 斜向用途水印：纯 Rust 5x7 点阵字体的高对比度斜向重复水印，可直接不可逆写入 RGBA
//!    像素缓冲区、无压缩 BMP 并输出标准 PNG/BMP，同时生成自包含纯本地水印 SVG 覆盖层；
//! 3. 只读 SD-JWT 披露解码器：解析 `<issuer_jwt>~<disc1>~...~[kb_jwt]`，按
//!    `SHA-256(disclosure)` 校验 `_sd` 哈希匹配度，零外网请求、零私钥签发、不冒称验签。

use std::io::Write;

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::crypto;
use crate::core::shamir::crc32_ieee;
use crate::ipc::{IpcError, IpcErrorCode};

pub const WATERMARK_DEFAULT_WIDTH: u32 = 800;
pub const WATERMARK_DEFAULT_HEIGHT: u32 = 600;
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const WATERMARK_SCALE: i64 = 2;
const WATERMARK_TILE_GAP_X: i64 = 36;
const WATERMARK_TILE_GAP_Y: i64 = 40;
const WATERMARK_ANGLE_COS: f64 = 0.866_025_403_784_438_6; // cos(30°)
const WATERMARK_ANGLE_SIN: f64 = 0.5; // sin(30°)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripMetadataOutcome {
    /// `"jpeg"` 或 `"png"`。
    pub format: String,
    pub bytes: Vec<u8>,
    pub removed_items: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatermarkApplyOutcome {
    pub width: u32,
    pub height: u32,
    pub modified_pixels: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SdJwtDisclosureView {
    pub index: usize,
    pub digest_b64u: String,
    pub matched: bool,
    pub salt: String,
    pub claim_name: Option<String>,
    pub claim_value: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SdJwtDecoded {
    pub issuer_header: Value,
    pub issuer_payload: Value,
    pub disclosures: Vec<SdJwtDisclosureView>,
    pub expected_digests: Vec<String>,
    pub unmatched_digests: Vec<String>,
    pub matched_disclosure_count: usize,
    pub unmatched_disclosure_count: usize,
    pub all_disclosures_matched: bool,
    pub all_digests_matched: bool,
    pub key_binding_present: bool,
    pub key_binding_header: Option<Value>,
    pub key_binding_payload: Option<Value>,
    pub sd_alg: String,
    pub signature_checked: bool,
}

fn validation_error(message: impl Into<String>, detail: impl Into<String>) -> IpcError {
    IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: message.into(),
        detail: Some(detail.into()),
    }
}

// ---------------------------------------------------------------------------
// 1. JPEG / PNG 元数据剥离
// ---------------------------------------------------------------------------

fn jpeg_marker_kept(marker: u8) -> bool {
    matches!(
        marker,
        0xDB | 0xC4 | 0xDD // DQT / DHT / DRI
            | 0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7
            | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF // SOF*
    )
}

fn jpeg_marker_label(marker: u8) -> String {
    match marker {
        0xE0..=0xEF => format!("APP{}", marker - 0xE0),
        0xFE => "COM".to_string(),
        0xC8 => "JPG".to_string(),
        0xCC => "DAC".to_string(),
        other => format!("0xFF{other:02X}"),
    }
}

/// 纯 Rust JPEG 段剥离：剔除所有 APP1 EXIF/XMP、APP2 ICC、APP13 IPTC、COM 等非白名单段。
pub fn strip_jpeg_metadata(input: &[u8]) -> Result<StripMetadataOutcome, IpcError> {
    if input.len() < 4 || input[0] != 0xFF || input[1] != 0xD8 {
        return Err(validation_error(
            "非法 JPEG 输入（缺少 SOI）",
            "PRIVACY_JPEG_INVALID",
        ));
    }
    let mut out = Vec::with_capacity(input.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut removed = Vec::new();
    let mut pos = 2usize;
    let mut seen_sos = false;
    let mut seen_eoi = false;

    while pos < input.len() {
        if input[pos] != 0xFF {
            return Err(validation_error(
                "JPEG 段边界损坏（缺少 0xFF 标记）",
                "PRIVACY_JPEG_INVALID",
            ));
        }
        while pos < input.len() && input[pos] == 0xFF {
            pos += 1;
        }
        if pos >= input.len() {
            return Err(validation_error(
                "JPEG 标记被截断",
                "PRIVACY_JPEG_TRUNCATED",
            ));
        }
        let marker = input[pos];
        pos += 1;
        if marker == 0x00 {
            return Err(validation_error(
                "JPEG 出现非法 0xFF00 标记",
                "PRIVACY_JPEG_INVALID",
            ));
        }
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            seen_eoi = true;
            break;
        }
        if marker == 0xD8 {
            return Err(validation_error(
                "JPEG 出现重复 SOI",
                "PRIVACY_JPEG_INVALID",
            ));
        }
        if marker == 0x01 {
            // TEM：无载荷的独立标记，保留。
            out.extend_from_slice(&[0xFF, 0x01]);
            continue;
        }
        if (0xD0..=0xD7).contains(&marker) {
            return Err(validation_error(
                "JPEG 在扫描段外出现 RST 标记",
                "PRIVACY_JPEG_INVALID",
            ));
        }
        if pos + 2 > input.len() {
            return Err(validation_error(
                "JPEG 段长度被截断",
                "PRIVACY_JPEG_TRUNCATED",
            ));
        }
        let segment_len = usize::from(u16::from_be_bytes([input[pos], input[pos + 1]]));
        if segment_len < 2 {
            return Err(validation_error(
                "JPEG 段长度非法",
                "PRIVACY_JPEG_INVALID",
            ));
        }
        let segment_end = pos
            .checked_add(segment_len)
            .ok_or_else(|| validation_error("JPEG 段长度溢出", "PRIVACY_JPEG_INVALID"))?;
        if segment_end > input.len() {
            return Err(validation_error(
                "JPEG 段数据被截断",
                "PRIVACY_JPEG_TRUNCATED",
            ));
        }

        if marker == 0xDA {
            // SOS：保留段头 + 后续熵编码数据，直到下一真实标记（含 EOI / 下一扫描）。
            out.extend_from_slice(&[0xFF, 0xDA]);
            out.extend_from_slice(&input[pos..segment_end]);
            seen_sos = true;
            pos = segment_end;
            loop {
                if pos >= input.len() {
                    return Err(validation_error(
                        "JPEG 熵编码数据被截断",
                        "PRIVACY_JPEG_TRUNCATED",
                    ));
                }
                let byte = input[pos];
                if byte != 0xFF {
                    out.push(byte);
                    pos += 1;
                    continue;
                }
                if pos + 1 >= input.len() {
                    return Err(validation_error(
                        "JPEG 熵编码尾部截断",
                        "PRIVACY_JPEG_TRUNCATED",
                    ));
                }
                let next = input[pos + 1];
                if next == 0x00 {
                    out.extend_from_slice(&[0xFF, 0x00]);
                    pos += 2;
                    continue;
                }
                if (0xD0..=0xD7).contains(&next) {
                    out.extend_from_slice(&[0xFF, next]);
                    pos += 2;
                    continue;
                }
                if next == 0xFF {
                    // 填充 FF：留待外层统一跳过，不写入多余填充。
                    break;
                }
                // 真实标记（EOI 或下一段）：留待外层解析。
                break;
            }
            continue;
        }

        if jpeg_marker_kept(marker) {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&input[pos..segment_end]);
        } else {
            removed.push(format!("{}:{}", jpeg_marker_label(marker), segment_len));
        }
        pos = segment_end;
    }

    if !seen_sos || !seen_eoi {
        return Err(validation_error(
            "JPEG 缺少 SOS 或 EOI，拒绝输出半成品",
            "PRIVACY_JPEG_TRUNCATED",
        ));
    }
    Ok(StripMetadataOutcome {
        format: "jpeg".to_string(),
        bytes: out,
        removed_items: removed,
    })
}

fn png_chunk_kept(kind: &[u8; 4]) -> bool {
    matches!(kind, b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" | b"tRNS")
}

/// 纯 Rust PNG 隐私块剥离：仅保留 IHDR / PLTE / IDAT / IEND / tRNS，并逐块校验 CRC32。
pub fn strip_png_metadata(input: &[u8]) -> Result<StripMetadataOutcome, IpcError> {
    if input.len() < 8 || &input[..8] != PNG_SIGNATURE {
        return Err(validation_error(
            "非法 PNG 输入（签名不匹配）",
            "PRIVACY_PNG_INVALID",
        ));
    }
    let mut out = Vec::with_capacity(input.len());
    out.extend_from_slice(PNG_SIGNATURE);
    let mut removed = Vec::new();
    let mut pos = 8usize;
    let mut seen_ihdr = false;
    let mut seen_iend = false;

    while pos < input.len() {
        if pos + 12 > input.len() {
            return Err(validation_error(
                "PNG 块头被截断",
                "PRIVACY_PNG_TRUNCATED",
            ));
        }
        let len = u32::from_be_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
            as usize;
        let kind: [u8; 4] = [input[pos + 4], input[pos + 5], input[pos + 6], input[pos + 7]];
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| validation_error("PNG 块长度溢出", "PRIVACY_PNG_INVALID"))?;
        let crc_end = data_end
            .checked_add(4)
            .ok_or_else(|| validation_error("PNG 块长度溢出", "PRIVACY_PNG_INVALID"))?;
        if crc_end > input.len() {
            return Err(validation_error(
                "PNG 块数据被截断",
                "PRIVACY_PNG_TRUNCATED",
            ));
        }
        let stored_crc = u32::from_be_bytes([
            input[data_end],
            input[data_end + 1],
            input[data_end + 2],
            input[data_end + 3],
        ]);
        let actual_crc = crc32_ieee(&input[pos + 4..data_end]);
        if stored_crc != actual_crc {
            return Err(validation_error(
                "PNG 块 CRC32 校验失败",
                "PRIVACY_PNG_CRC_MISMATCH",
            ));
        }
        if !seen_ihdr && &kind != b"IHDR" {
            return Err(validation_error(
                "PNG 首块必须为 IHDR",
                "PRIVACY_PNG_INVALID",
            ));
        }
        if &kind == b"IHDR" {
            if seen_ihdr || len != 13 {
                return Err(validation_error(
                    "PNG IHDR 结构非法",
                    "PRIVACY_PNG_INVALID",
                ));
            }
            seen_ihdr = true;
        }
        if &kind == b"IEND" {
            if seen_iend || len != 0 {
                return Err(validation_error(
                    "PNG IEND 结构非法",
                    "PRIVACY_PNG_INVALID",
                ));
            }
            seen_iend = true;
        }
        if png_chunk_kept(&kind) {
            out.extend_from_slice(&input[pos..crc_end]);
        } else {
            removed.push(format!("{}:{}", String::from_utf8_lossy(&kind), len));
        }
        pos = crc_end;
        if seen_iend {
            break;
        }
    }
    if !seen_ihdr || !seen_iend {
        return Err(validation_error(
            "PNG 缺少 IHDR 或 IEND",
            "PRIVACY_PNG_TRUNCATED",
        ));
    }
    Ok(StripMetadataOutcome {
        format: "png".to_string(),
        bytes: out,
        removed_items: removed,
    })
}

/// 按魔数自动识别 JPEG / PNG 并执行元数据剥离。
pub fn strip_image_metadata(input: &[u8]) -> Result<StripMetadataOutcome, IpcError> {
    if input.len() >= 2 && input[0] == 0xFF && input[1] == 0xD8 {
        strip_jpeg_metadata(input)
    } else if input.len() >= 8 && &input[..8] == PNG_SIGNATURE {
        strip_png_metadata(input)
    } else {
        Err(validation_error(
            "仅支持 JPEG / PNG 图像元数据剥离",
            "PRIVACY_UNSUPPORTED_IMAGE_FORMAT",
        ))
    }
}

// ---------------------------------------------------------------------------
// 1.5 位图像素解码（PNG / JPEG / BMP，零字库体积税，统一紧凑 RGBA）
// ---------------------------------------------------------------------------

const MAX_IMAGE_DIM: u32 = 8192;
const MAX_IMAGE_PIXELS: u64 = 25_000_000;

fn validate_image_dims(width: u32, height: u32, context: &str) -> Result<usize, IpcError> {
    let pixels = (width as u64)
        .checked_mul(height as u64)
        .ok_or_else(|| {
            validation_error(
                format!("{context} 尺寸溢出"),
                "PRIVACY_IMAGE_DIM_EXCEEDED",
            )
        })?;
    if width == 0
        || height == 0
        || width > MAX_IMAGE_DIM
        || height > MAX_IMAGE_DIM
        || pixels > MAX_IMAGE_PIXELS
    {
        return Err(validation_error(
            format!(
                "{context} 图像尺寸超限（需 <= {MAX_IMAGE_DIM}×{MAX_IMAGE_DIM} 且 <= {MAX_IMAGE_PIXELS} 像素）"
            ),
            "PRIVACY_IMAGE_DIM_EXCEEDED",
        ));
    }
    usize::try_from(pixels * 4)
        .map_err(|_| validation_error(format!("{context} 像素缓冲区溢出"), "PRIVACY_IMAGE_DIM_EXCEEDED"))
}

/// 纯 Rust PNG 像素解码（天然仅取像素，剥离全部 eXIf / tEXt / iTXt / zTXt / tIME 元数据）。
pub fn decode_png_rgba(input: &[u8]) -> Result<(u32, u32, Vec<u8>), IpcError> {
    if input.len() < 8 || &input[..8] != PNG_SIGNATURE {
        return Err(validation_error(
            "非法 PNG 输入（魔数不符）",
            "PRIVACY_PNG_INVALID",
        ));
    }
    let mut decoder = png::Decoder::new(std::io::Cursor::new(input));
    decoder.set_transformations(
        png::Transformations::EXPAND
            | png::Transformations::STRIP_16
            | png::Transformations::ALPHA,
    );
    decoder.set_ignore_text_chunk(true);
    let mut reader = decoder
        .read_info()
        .map_err(|err| validation_error(format!("PNG 头解析失败: {err}"), "PRIVACY_PNG_INVALID"))?;
    let (width, height) = {
        let info = reader.info();
        (info.width, info.height)
    };
    let expected = validate_image_dims(width, height, "PNG")?;
    let buffer_size = reader.output_buffer_size().ok_or_else(|| {
        validation_error("PNG 输出缓冲区尺寸溢出", "PRIVACY_IMAGE_DIM_EXCEEDED")
    })?;
    let mut buf = vec![0u8; buffer_size];
    let out_info = reader
        .next_frame(&mut buf)
        .map_err(|err| validation_error(format!("PNG 像素解码失败: {err}"), "PRIVACY_PNG_INVALID"))?;
    if out_info.width != width || out_info.height != height {
        return Err(validation_error(
            "PNG 输出尺寸与 IHDR 不一致",
            "PRIVACY_PNG_INVALID",
        ));
    }
    let data = &buf[..out_info.buffer_size()];
    let mut rgba = vec![0u8; expected];
    let pixel_count = (width as usize) * (height as usize);
    match out_info.color_type {
        png::ColorType::Rgba => {
            if data.len() < expected {
                return Err(validation_error("PNG RGBA 数据截断", "PRIVACY_PNG_TRUNCATED"));
            }
            rgba.copy_from_slice(&data[..expected]);
        }
        png::ColorType::Rgb => {
            if data.len() < pixel_count * 3 {
                return Err(validation_error("PNG RGB 数据截断", "PRIVACY_PNG_TRUNCATED"));
            }
            for i in 0..pixel_count {
                rgba[i * 4] = data[i * 3];
                rgba[i * 4 + 1] = data[i * 3 + 1];
                rgba[i * 4 + 2] = data[i * 3 + 2];
                rgba[i * 4 + 3] = 255;
            }
        }
        png::ColorType::GrayscaleAlpha => {
            if data.len() < pixel_count * 2 {
                return Err(validation_error(
                    "PNG 灰度透明数据截断",
                    "PRIVACY_PNG_TRUNCATED",
                ));
            }
            for i in 0..pixel_count {
                let g = data[i * 2];
                rgba[i * 4] = g;
                rgba[i * 4 + 1] = g;
                rgba[i * 4 + 2] = g;
                rgba[i * 4 + 3] = data[i * 2 + 1];
            }
        }
        png::ColorType::Grayscale => {
            if data.len() < pixel_count {
                return Err(validation_error(
                    "PNG 灰度数据截断",
                    "PRIVACY_PNG_TRUNCATED",
                ));
            }
            for i in 0..pixel_count {
                let g = data[i];
                rgba[i * 4] = g;
                rgba[i * 4 + 1] = g;
                rgba[i * 4 + 2] = g;
                rgba[i * 4 + 3] = 255;
            }
        }
        png::ColorType::Indexed => {
            return Err(validation_error(
                "PNG 调色板展开失败",
                "PRIVACY_PNG_INVALID",
            ));
        }
    }
    Ok((width, height, rgba))
}

#[cfg(windows)]
fn decode_jpeg_rgba_wic(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), IpcError> {
    use windows::core::Interface;
    use windows::Win32::Graphics::Imaging::{
        CLSID_WICImagingFactory, GUID_WICPixelFormat32bppBGRA, IWICBitmapSource,
        IWICImagingFactory, WICBitmapDitherTypeNone, WICBitmapPaletteTypeCustom,
        WICDecodeMetadataCacheOnDemand,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, IStream, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };

    let co_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let need_uninit = co_hr.0 >= 0;
    let result = (|| -> Result<(u32, u32, Vec<u8>), IpcError> {
        let factory: IWICImagingFactory =
            unsafe { CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER) }
                .map_err(|err| validation_error(format!("WIC 工厂初始化失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        let stream = unsafe { factory.CreateStream() }
            .map_err(|err| validation_error(format!("WIC 内存流创建失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        unsafe { stream.InitializeFromMemory(bytes) }
            .map_err(|err| validation_error(format!("WIC 内存流绑定失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        let istream: IStream = stream
            .cast()
            .map_err(|err| validation_error(format!("WIC 流接口转换失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        let decoder = unsafe {
            factory.CreateDecoderFromStream(
                &istream,
                std::ptr::null(),
                WICDecodeMetadataCacheOnDemand,
            )
        }
        .map_err(|err| validation_error(format!("JPEG 解码器创建失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        let frame = unsafe { decoder.GetFrame(0) }
            .map_err(|err| validation_error(format!("JPEG 帧读取失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        let mut width = 0u32;
        let mut height = 0u32;
        unsafe { frame.GetSize(&mut width, &mut height) }
            .map_err(|err| validation_error(format!("JPEG 尺寸读取失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        let expected = validate_image_dims(width, height, "JPEG")?;
        let converter = unsafe { factory.CreateFormatConverter() }
            .map_err(|err| validation_error(format!("WIC 格式转换器创建失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        let source: IWICBitmapSource = frame
            .cast()
            .map_err(|err| validation_error(format!("WIC 源接口转换失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        unsafe {
            converter.Initialize(
                &source,
                &GUID_WICPixelFormat32bppBGRA,
                WICBitmapDitherTypeNone,
                None,
                0.0,
                WICBitmapPaletteTypeCustom,
            )
        }
        .map_err(|err| validation_error(format!("WIC 像素格式转换失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        let mut bgra = vec![0u8; expected];
        let stride = width
            .checked_mul(4)
            .ok_or_else(|| validation_error("JPEG 行跨度过大", "PRIVACY_IMAGE_DIM_EXCEEDED"))?;
        unsafe { converter.CopyPixels(std::ptr::null(), stride, &mut bgra) }
            .map_err(|err| validation_error(format!("JPEG 像素拷贝失败: {err}"), "PRIVACY_JPEG_DECODE_FAILED"))?;
        let mut rgba = vec![0u8; expected];
        for i in 0..(width as usize * height as usize) {
            rgba[i * 4] = bgra[i * 4 + 2];
            rgba[i * 4 + 1] = bgra[i * 4 + 1];
            rgba[i * 4 + 2] = bgra[i * 4];
            rgba[i * 4 + 3] = bgra[i * 4 + 3];
        }
        Ok((width, height, rgba))
    })();
    if need_uninit {
        unsafe { CoUninitialize() };
    }
    result
}

/// 按魔数识别 PNG / JPEG / BMP 并解码为紧凑 RGBA；JPEG 先剥离 EXIF/APPn 再交系统 WIC 解码。
pub fn decode_image_rgba(input: &[u8]) -> Result<(String, u32, u32, Vec<u8>), IpcError> {
    if input.len() >= 8 && &input[..8] == PNG_SIGNATURE {
        let (width, height, rgba) = decode_png_rgba(input)?;
        return Ok(("png".to_string(), width, height, rgba));
    }
    if input.len() >= 2 && &input[..2] == b"BM" {
        let (width, height, rgba) = decode_bmp_rgba(input)?;
        return Ok(("bmp".to_string(), width, height, rgba));
    }
    if input.len() >= 2 && input[0] == 0xFF && input[1] == 0xD8 {
        let stripped = strip_jpeg_metadata(input)?;
        #[cfg(windows)]
        {
            let (width, height, rgba) = decode_jpeg_rgba_wic(&stripped.bytes)?;
            return Ok(("jpeg".to_string(), width, height, rgba));
        }
        #[cfg(not(windows))]
        {
            let _ = stripped;
            return Err(validation_error(
                "当前平台不支持原始 JPEG 像素解码，请先转 PNG 帧再合成",
                "PRIVACY_JPEG_DECODE_UNSUPPORTED_PLATFORM",
            ));
        }
    }
    Err(validation_error(
        "不支持的图像格式（仅支持 PNG / JPEG / BMP）",
        "PRIVACY_UNSUPPORTED_IMAGE_FORMAT",
    ))
}

// ---------------------------------------------------------------------------
// 2. 斜向用途水印 + PNG/BMP/SVG 输出
// ---------------------------------------------------------------------------

fn glyph_rows(ch: char) -> [u8; 7] {
    let up = ch.to_ascii_uppercase();
    let rows = match up {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x15, 0x0A],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06],
        ':' => [0x00, 0x06, 0x06, 0x00, 0x06, 0x06, 0x00],
        '/' => [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '·' => [0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00],
        _ => {
            // 非 ASCII 字符（如 CJK）：由码点确定性派生的 5x7 块状占位字形，保证可见且可区分。
            let mut seed = (ch as u32).wrapping_mul(2_654_435_761) ^ 0x9E37_79B9;
            let mut rows = [0u8; 7];
            for (row_idx, slot) in rows.iter_mut().enumerate() {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                let mut bits = (seed & 0x1F) as u8;
                if row_idx == 0 || row_idx == 6 {
                    bits |= 0x1F;
                }
                *slot = bits;
            }
            rows
        }
    };
    rows
}

fn text_glyphs(text: &str) -> Vec<[u8; 7]> {
    text.chars().map(glyph_rows).collect()
}

fn watermark_text_pixel(glyphs: &[[u8; 7]], tile_u: i64, tile_v: i64) -> bool {
    let glyph_w = 5 * WATERMARK_SCALE;
    let glyph_h = 7 * WATERMARK_SCALE;
    let advance = 6 * WATERMARK_SCALE;
    if glyphs.is_empty() || tile_v < 0 || tile_v >= glyph_h || tile_u < 0 {
        return false;
    }
    let idx = (tile_u / advance) as usize;
    if idx >= glyphs.len() {
        return false;
    }
    let local_x = tile_u % advance;
    if local_x >= glyph_w {
        return false;
    }
    let col = (local_x / WATERMARK_SCALE) as usize;
    let row = (tile_v / WATERMARK_SCALE) as usize;
    if row >= 7 || col >= 5 {
        return false;
    }
    (glyphs[idx][row] >> (4 - col)) & 1 == 1
}

/// 在 RGBA 像素缓冲区上不可逆写入高对比度斜向重复水印；返回被写入的像素数。
pub fn apply_diagonal_watermark_rgba(
    width: u32,
    height: u32,
    rgba: &mut [u8],
    text: &str,
) -> Result<usize, IpcError> {
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return Err(validation_error(
            "水印画布尺寸非法（需 1..=8192）",
            "PRIVACY_WATERMARK_DIM_INVALID",
        ));
    }
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| validation_error("画布尺寸溢出", "PRIVACY_WATERMARK_DIM_INVALID"))?;
    if rgba.len() != expected {
        return Err(validation_error(
            "RGBA 缓冲区长度与宽高不符",
            "PRIVACY_WATERMARK_BUFFER_INVALID",
        ));
    }
    if text.trim().is_empty() {
        return Err(validation_error(
            "水印文字不得为空",
            "PRIVACY_WATERMARK_TEXT_REQUIRED",
        ));
    }
    let glyphs = text_glyphs(text);
    let text_width = (glyphs.len() as i64) * 6 * WATERMARK_SCALE;
    let tile_w = (text_width + WATERMARK_TILE_GAP_X).max(8);
    let tile_h = 7 * WATERMARK_SCALE + WATERMARK_TILE_GAP_Y;

    let mut modified = 0usize;
    for y in 0..height {
        for x in 0..width {
            let xf = f64::from(x);
            let yf = f64::from(y);
            let u = xf * WATERMARK_ANGLE_COS + yf * WATERMARK_ANGLE_SIN;
            let v = -xf * WATERMARK_ANGLE_SIN + yf * WATERMARK_ANGLE_COS;
            let tu = u.rem_euclid(tile_w as f64) as i64;
            let tv = v.rem_euclid(tile_h as f64) as i64;
            if !watermark_text_pixel(&glyphs, tu, tv) {
                continue;
            }
            let offset = ((y as usize) * (width as usize) + (x as usize)) * 4;
            let r = u32::from(rgba[offset]);
            let g = u32::from(rgba[offset + 1]);
            let b = u32::from(rgba[offset + 2]);
            let luma = (299 * r + 587 * g + 114 * b) / 1000;
            // 高对比度反色写入：亮底写深色、暗底写亮色，并强制不透明。
            let (nr, ng, nb) = if luma >= 128 {
                (18u8, 18u8, 18u8)
            } else {
                (240u8, 240u8, 240u8)
            };
            let before = (rgba[offset], rgba[offset + 1], rgba[offset + 2]);
            rgba[offset] = nr;
            rgba[offset + 1] = ng;
            rgba[offset + 2] = nb;
            rgba[offset + 3] = 255;
            if before != (nr, ng, nb) || rgba[offset + 3] == 255 {
                modified += 1;
            }
        }
    }
    Ok(modified)
}

/// 从纯色画布（默认白底）生成带斜向水印的 RGBA 缓冲区。
pub fn build_watermarked_canvas_rgba(
    width: u32,
    height: u32,
    text: &str,
) -> Result<(Vec<u8>, usize), IpcError> {
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return Err(validation_error(
            "水印画布尺寸非法（需 1..=8192）",
            "PRIVACY_WATERMARK_DIM_INVALID",
        ));
    }
    let len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| validation_error("画布尺寸溢出", "PRIVACY_WATERMARK_DIM_INVALID"))?;
    let mut rgba = vec![255u8; len];
    let modified = apply_diagonal_watermark_rgba(width, height, &mut rgba, text)?;
    Ok((rgba, modified))
}

/// 把 RGBA 缓冲区编码为标准 24-bit 无压缩 BMP（BI_RGB，bottom-up）。
pub fn encode_bmp_24_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, IpcError> {
    let _ = validate_image_dims(width, height, "BMP")?;
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| validation_error("BMP 尺寸溢出", "PRIVACY_BMP_INVALID"))?;
    if rgba.len() != expected {
        return Err(validation_error(
            "BMP RGBA 缓冲区长度与宽高不符",
            "PRIVACY_BMP_INVALID",
        ));
    }
    let row_stride = ((width as usize * 3) + 3) & !3;
    let pixel_bytes = row_stride
        .checked_mul(height as usize)
        .ok_or_else(|| validation_error("BMP 像素区溢出", "PRIVACY_BMP_INVALID"))?;
    let file_size = 54usize
        .checked_add(pixel_bytes)
        .ok_or_else(|| validation_error("BMP 文件大小溢出", "PRIVACY_BMP_INVALID"))?;
    let mut out = Vec::with_capacity(file_size);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&(height as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    debug_assert_eq!(out.len(), 54);
    let mut row_buf = vec![0u8; row_stride];
    for y in (0..height as usize).rev() {
        row_buf.fill(0);
        for x in 0..width as usize {
            let src = (y * width as usize + x) * 4;
            let dst = x * 3;
            row_buf[dst] = rgba[src + 2]; // B
            row_buf[dst + 1] = rgba[src + 1]; // G
            row_buf[dst + 2] = rgba[src]; // R
        }
        out.extend_from_slice(&row_buf);
    }
    Ok(out)
}

/// 读取无压缩 BMP 尺寸（仅支持 24/32-bit BI_RGB）。
pub fn read_bmp_dimensions(input: &[u8]) -> Result<(u32, u32), IpcError> {
    let (width, height, _) = decode_bmp_rgba(input)?;
    Ok((width, height))
}

pub fn decode_bmp_rgba(input: &[u8]) -> Result<(u32, u32, Vec<u8>), IpcError> {
    if input.len() < 54 || &input[..2] != b"BM" {
        return Err(validation_error(
            "非法 BMP 输入（文件头不完整）",
            "PRIVACY_BMP_INVALID",
        ));
    }
    let pixel_offset = u32::from_le_bytes([input[10], input[11], input[12], input[13]]) as usize;
    let header_size = u32::from_le_bytes([input[14], input[15], input[16], input[17]]) as usize;
    if header_size < 40 || pixel_offset < 14 + header_size || pixel_offset > input.len() {
        return Err(validation_error(
            "BMP 头信息非法",
            "PRIVACY_BMP_INVALID",
        ));
    }
    let width_i = i32::from_le_bytes([input[18], input[19], input[20], input[21]]);
    let height_i = i32::from_le_bytes([input[22], input[23], input[24], input[25]]);
    let planes = u16::from_le_bytes([input[26], input[27]]);
    let bit_count = u16::from_le_bytes([input[28], input[29]]);
    let compression = u32::from_le_bytes([input[30], input[31], input[32], input[33]]);
    if planes != 1 || compression != 0 || !matches!(bit_count, 24 | 32) {
        return Err(validation_error(
            "BMP 仅支持无压缩 24/32-bit BI_RGB",
            "PRIVACY_BMP_UNSUPPORTED",
        ));
    }
    if width_i <= 0 || height_i == 0 || height_i == i32::MIN {
        return Err(validation_error("BMP 宽高非法", "PRIVACY_BMP_INVALID"));
    }
    let width = width_i as u32;
    let height = height_i.unsigned_abs();
    let _ = validate_image_dims(width, height, "BMP")?;
    let top_down = height_i < 0;
    let bytes_per_pixel = (bit_count / 8) as usize;
    let row_stride = ((width as usize * bytes_per_pixel) + 3) & !3;
    let pixel_bytes = row_stride
        .checked_mul(height as usize)
        .ok_or_else(|| validation_error("BMP 像素区溢出", "PRIVACY_BMP_INVALID"))?;
    if pixel_offset
        .checked_add(pixel_bytes)
        .map(|end| end > input.len())
        .unwrap_or(true)
    {
        return Err(validation_error(
            "BMP 像素数据被截断",
            "PRIVACY_BMP_TRUNCATED",
        ));
    }
    let mut rgba = vec![0u8; width as usize * height as usize * 4];
    let pixels = &input[pixel_offset..pixel_offset + pixel_bytes];
    for file_row in 0..height as usize {
        let dst_y = if top_down {
            file_row
        } else {
            height as usize - 1 - file_row
        };
        let src_row = &pixels[file_row * row_stride..file_row * row_stride + width as usize * bytes_per_pixel];
        for x in 0..width as usize {
            let s = x * bytes_per_pixel;
            let d = (dst_y * width as usize + x) * 4;
            rgba[d] = src_row[s + 2];
            rgba[d + 1] = src_row[s + 1];
            rgba[d + 2] = src_row[s];
            rgba[d + 3] = if bytes_per_pixel == 4 { src_row[s + 3] } else { 255 };
        }
    }
    Ok((width, height, rgba))
}

/// 对无压缩 24/32-bit BMP 的像素矩阵不可逆叠加斜向水印并输出标准 24-bit BMP。
pub fn apply_diagonal_watermark_bmp(
    input_bmp: &[u8],
    text: &str,
) -> Result<(Vec<u8>, WatermarkApplyOutcome), IpcError> {
    let (width, height, mut rgba) = decode_bmp_rgba(input_bmp)?;
    let modified_pixels = apply_diagonal_watermark_rgba(width, height, &mut rgba, text)?;
    let bytes = encode_bmp_24_rgba(width, height, &rgba)?;
    Ok((
        bytes,
        WatermarkApplyOutcome {
            width,
            height,
            modified_pixels,
        },
    ))
}

fn composite_overlay_rgba_inner(
    base_w: u32,
    base_h: u32,
    base_rgba: &mut [u8],
    overlay_w: u32,
    overlay_h: u32,
    overlay_rgba: &[u8],
) -> Result<usize, IpcError> {
    let expected = validate_image_dims(base_w, base_h, "水印底图")?;
    if base_rgba.len() != expected {
        return Err(validation_error(
            "RGBA 缓冲区长度与宽高不符",
            "PRIVACY_WATERMARK_BUFFER_INVALID",
        ));
    }
    if overlay_w == 0 || overlay_h == 0 || overlay_w > base_w || overlay_h > base_h {
        return Err(validation_error(
            "水印蒙版尺寸非法或大于底图",
            "PRIVACY_WATERMARK_OVERLAY_DIM_MISMATCH",
        ));
    }
    let overlay_expected = validate_image_dims(overlay_w, overlay_h, "水印蒙版")?;
    if overlay_rgba.len() != overlay_expected {
        return Err(validation_error(
            "水印蒙版 RGBA 缓冲区长度不符",
            "PRIVACY_WATERMARK_OVERLAY_DIM_MISMATCH",
        ));
    }
    let mut modified = 0usize;
    for y in 0..base_h {
        let oy = y % overlay_h;
        for x in 0..base_w {
            let ox = x % overlay_w;
            let o = ((oy as usize) * (overlay_w as usize) + ox as usize) * 4;
            let oa = overlay_rgba[o + 3] as u32;
            if oa == 0 {
                continue;
            }
            let b = ((y as usize) * (base_w as usize) + x as usize) * 4;
            let inv = 255 - oa;
            let sr = overlay_rgba[o] as u32;
            let sg = overlay_rgba[o + 1] as u32;
            let sb = overlay_rgba[o + 2] as u32;
            let br = base_rgba[b] as u32;
            let bg = base_rgba[b + 1] as u32;
            let bb = base_rgba[b + 2] as u32;
            let ba = base_rgba[b + 3] as u32;
            let nr = ((sr * oa + br * inv + 127) / 255) as u8;
            let ng = ((sg * oa + bg * inv + 127) / 255) as u8;
            let nb = ((sb * oa + bb * inv + 127) / 255) as u8;
            let na = ((oa * 255 + ba * inv + 127) / 255).min(255) as u8;
            let changed = nr != base_rgba[b]
                || ng != base_rgba[b + 1]
                || nb != base_rgba[b + 2]
                || na != base_rgba[b + 3];
            base_rgba[b] = nr;
            base_rgba[b + 1] = ng;
            base_rgba[b + 2] = nb;
            base_rgba[b + 3] = na;
            if changed {
                modified += 1;
            }
        }
    }
    if modified == 0 {
        return Err(validation_error(
            "水印蒙版为空，未写入任何像素",
            "PRIVACY_WATERMARK_OVERLAY_EMPTY",
        ));
    }
    Ok(modified)
}

/// 将透明水印蒙版 PNG（Porter-Duff Source-Over）不可逆混合到底图 RGBA；蒙版小于底图时平铺对齐。
pub fn composite_watermark_overlay_rgba(
    base_w: u32,
    base_h: u32,
    base_rgba: &mut [u8],
    overlay_png: &[u8],
) -> Result<usize, IpcError> {
    let (overlay_w, overlay_h, overlay_rgba) = decode_png_rgba(overlay_png)?;
    composite_overlay_rgba_inner(
        base_w,
        base_h,
        base_rgba,
        overlay_w,
        overlay_h,
        &overlay_rgba,
    )
}

#[cfg(windows)]
fn render_gdi_text_coverage(text: &str, pixel_height: i32) -> Result<(u32, u32, Vec<u8>), IpcError> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{COLORREF, SIZE};
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject, GetTextExtentPoint32W,
        SelectObject, SetBkMode, SetTextColor, TextOutW, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        DEFAULT_CHARSET, DEFAULT_PITCH, DIB_RGB_COLORS, FF_DONTCARE, FW_BOLD, HDC, HFONT, HGDIOBJ,
        OUT_DEFAULT_PRECIS, ANTIALIASED_QUALITY, CLIP_DEFAULT_PRECIS, TRANSPARENT,
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(validation_error(
            "水印文字不得为空",
            "PRIVACY_WATERMARK_TEXT_REQUIRED",
        ));
    }
    let wide: Vec<u16> = trimmed.encode_utf16().collect();
    let hdc = unsafe { CreateCompatibleDC(None) };
    if hdc.is_invalid() {
        return Err(validation_error(
            "GDI 内存 DC 创建失败",
            "PRIVACY_WATERMARK_RASTERIZE_FAILED",
        ));
    }
    let outcome = (|| -> Result<(u32, u32, Vec<u8>), IpcError> {
        let mut selected_font: Option<(HFONT, HGDIOBJ)> = None;
        for face in ["Microsoft YaHei UI", "Microsoft YaHei", "SimSun", "Segoe UI"] {
            let face_wide: Vec<u16> = face.encode_utf16().chain(std::iter::once(0)).collect();
            let font = unsafe {
                CreateFontW(
                    -pixel_height.max(8),
                    0,
                    0,
                    0,
                    FW_BOLD.0 as i32,
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET,
                    OUT_DEFAULT_PRECIS,
                    CLIP_DEFAULT_PRECIS,
                    ANTIALIASED_QUALITY,
                    (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
                    PCWSTR(face_wide.as_ptr()),
                )
            };
            if !font.is_invalid() {
                let old_font = unsafe { SelectObject(hdc, HGDIOBJ(font.0)) };
                selected_font = Some((font, old_font));
                break;
            }
        }
        let Some((font, old_font)) = selected_font else {
            return Err(validation_error(
                "系统字形创建失败",
                "PRIVACY_WATERMARK_RASTERIZE_FAILED",
            ));
        };
        let mut size = SIZE { cx: 0, cy: 0 };
        unsafe {
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, COLORREF(0x00FFFFFF));
            let _ = GetTextExtentPoint32W(hdc, &wide, &mut size);
        }
        let tile_w = (size.cx.max(16) as u32).saturating_add(8).min(4096);
        let tile_h = (pixel_height.max(size.cy).max(8) as u32).saturating_add(8);
        let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: tile_w as i32,
            biHeight: -(tile_h as i32),
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };
        let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
        let dib = match unsafe { CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits, None, 0) }
        {
            Ok(dib) => dib,
            Err(err) => {
                unsafe {
                    SelectObject(hdc, old_font);
                    let _ = DeleteObject(HGDIOBJ(font.0));
                }
                return Err(validation_error(
                    format!("GDI 离屏位图创建失败: {err}"),
                    "PRIVACY_WATERMARK_RASTERIZE_FAILED",
                ));
            }
        };
        let old_bmp = unsafe { SelectObject(hdc, HGDIOBJ(dib.0)) };
        unsafe {
            let _ = TextOutW(hdc, 2, 2, &wide);
        }
        let byte_len = (tile_w as usize).saturating_mul(tile_h as usize).saturating_mul(4);
        let mut coverage = vec![0u8; (tile_w as usize) * (tile_h as usize)];
        if !bits.is_null() && byte_len > 0 {
            let raw = unsafe { std::slice::from_raw_parts(bits as *const u8, byte_len) };
            for i in 0..coverage.len() {
                let b = raw[i * 4] as u16;
                let g = raw[i * 4 + 1] as u16;
                let r = raw[i * 4 + 2] as u16;
                coverage[i] = ((b + g + r) / 3) as u8;
            }
        }
        unsafe {
            SelectObject(hdc, old_bmp);
            SelectObject(hdc, old_font);
            let _ = DeleteObject(HGDIOBJ(dib.0));
            let _ = DeleteObject(HGDIOBJ(font.0));
        }
        Ok((tile_w, tile_h, coverage))
    })();
    unsafe {
        let _ = DeleteDC(hdc as HDC);
    }
    outcome
}

/// 无头 Rust 路径的系统字形中文水印 Alpha 蒙版（Windows GDI 零字库文件；非 Windows 回退 5×7 点阵）。
#[cfg(windows)]
fn rasterize_system_cjk_watermark_rgba(
    width: u32,
    height: u32,
    text: &str,
) -> Result<Vec<u8>, IpcError> {
    let len = validate_image_dims(width, height, "水印画布")?;
    let font_px = ((height / 16).clamp(14, 56)) as i32;
    let (tile_w, tile_h, coverage) = render_gdi_text_coverage(text, font_px)?;
    let period_w = (tile_w as f64) + 28.0;
    let period_h = (tile_h as f64) + 24.0;
    let mut out = vec![0u8; len];
    for y in 0..height {
        let yf = f64::from(y);
        for x in 0..width {
            let xf = f64::from(x);
            let u = xf * WATERMARK_ANGLE_COS + yf * WATERMARK_ANGLE_SIN;
            let v = -xf * WATERMARK_ANGLE_SIN + yf * WATERMARK_ANGLE_COS;
            let tu = u.rem_euclid(period_w) as u32;
            let tv = v.rem_euclid(period_h) as u32;
            if tu >= tile_w || tv >= tile_h {
                continue;
            }
            let cov = coverage[(tv as usize) * (tile_w as usize) + (tu as usize)];
            if cov == 0 {
                continue;
            }
            let alpha = ((u32::from(cov) * 132) / 255).max(1) as u8;
            let o = ((y as usize) * (width as usize) + (x as usize)) * 4;
            out[o] = 34;
            out[o + 1] = 34;
            out[o + 2] = 34;
            out[o + 3] = alpha;
        }
    }
    Ok(out)
}

#[cfg(not(windows))]
fn rasterize_system_cjk_watermark_rgba(
    width: u32,
    height: u32,
    text: &str,
) -> Result<Vec<u8>, IpcError> {
    let len = validate_image_dims(width, height, "水印画布")?;
    if text.trim().is_empty() {
        return Err(validation_error(
            "水印文字不得为空",
            "PRIVACY_WATERMARK_TEXT_REQUIRED",
        ));
    }
    let glyphs = text_glyphs(text);
    let text_width = (glyphs.len() as i64) * 6 * WATERMARK_SCALE;
    let tile_w = (text_width + WATERMARK_TILE_GAP_X).max(8);
    let tile_h = 7 * WATERMARK_SCALE + WATERMARK_TILE_GAP_Y;
    let mut out = vec![0u8; len];
    for y in 0..height {
        let yf = f64::from(y);
        for x in 0..width {
            let xf = f64::from(x);
            let u = xf * WATERMARK_ANGLE_COS + yf * WATERMARK_ANGLE_SIN;
            let v = -xf * WATERMARK_ANGLE_SIN + yf * WATERMARK_ANGLE_COS;
            let tu = u.rem_euclid(tile_w as f64) as i64;
            let tv = v.rem_euclid(tile_h as f64) as i64;
            if !watermark_text_pixel(&glyphs, tu, tv) {
                continue;
            }
            let o = ((y as usize) * (width as usize) + (x as usize)) * 4;
            out[o] = 34;
            out[o + 1] = 34;
            out[o + 2] = 34;
            out[o + 3] = 170;
        }
    }
    Ok(out)
}

/// 对已解码 RGBA 缓冲区按系统字形/点阵写入斜向水印（无蒙版时的无头兜底路径）。
pub fn apply_watermark_to_rgba(
    width: u32,
    height: u32,
    rgba: &mut [u8],
    text: &str,
) -> Result<usize, IpcError> {
    let expected = validate_image_dims(width, height, "水印底图")?;
    if rgba.len() != expected {
        return Err(validation_error(
            "RGBA 缓冲区长度与宽高不符",
            "PRIVACY_WATERMARK_BUFFER_INVALID",
        ));
    }
    #[cfg(windows)]
    {
        let overlay = rasterize_system_cjk_watermark_rgba(width, height, text)?;
        composite_overlay_rgba_inner(width, height, rgba, width, height, &overlay)
    }
    #[cfg(not(windows))]
    {
        apply_diagonal_watermark_rgba(width, height, rgba, text)
    }
}

/// 统一 PNG / JPEG / BMP 斜向水印入口：优先合成透明蒙版 PNG；缺省则走系统字形/点阵兜底；
/// 输出恒为无元数据标准 8-bit RGBA PNG。
pub fn apply_diagonal_watermark_image(
    input: &[u8],
    text: &str,
    overlay_png: Option<&[u8]>,
) -> Result<(Vec<u8>, WatermarkApplyOutcome), IpcError> {
    let (_format, width, height, mut rgba) = decode_image_rgba(input)?;
    let modified_pixels = match overlay_png {
        Some(overlay) => composite_watermark_overlay_rgba(width, height, &mut rgba, overlay)?,
        None => apply_watermark_to_rgba(width, height, &mut rgba, text)?,
    };
    let bytes = encode_png_rgba(width, height, &rgba)?;
    Ok((
        bytes,
        WatermarkApplyOutcome {
            width,
            height,
            modified_pixels,
        },
    ))
}

fn write_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(kind);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32_ieee(&crc_input).to_be_bytes());
}

/// 纯 Rust RGBA -> 标准 8-bit RGBA PNG 编码（zlib 压缩 + 每块 CRC32）。
pub fn encode_png_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, IpcError> {
    let _ = validate_image_dims(width, height, "PNG")?;
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| validation_error("PNG 尺寸溢出", "PRIVACY_PNG_INVALID"))?;
    if rgba.len() != expected {
        return Err(validation_error(
            "PNG RGBA 缓冲区长度与宽高不符",
            "PRIVACY_PNG_INVALID",
        ));
    }
    let row_len = width as usize * 4;
    let mut raw = Vec::with_capacity((row_len + 1) * height as usize);
    for y in 0..height as usize {
        raw.push(0u8); // filter None
        raw.extend_from_slice(&rgba[y * row_len..(y + 1) * row_len]);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&raw)
        .map_err(|err| IpcError::storage(format!("PNG zlib 写入失败: {err}")))?;
    let compressed = encoder
        .finish()
        .map_err(|err| IpcError::storage(format!("PNG zlib 压缩失败: {err}")))?;

    let mut out = Vec::with_capacity(compressed.len() + 64);
    out.extend_from_slice(PNG_SIGNATURE);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // color type RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IDAT", &compressed);
    write_png_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// 生成纯本地自包含的斜向重复水印 SVG 覆盖层（无脚本、无外链资源）。
pub fn render_watermark_svg(width: u32, height: u32, text: &str) -> Result<String, IpcError> {
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return Err(validation_error(
            "水印 SVG 尺寸非法（需 1..=8192）",
            "PRIVACY_WATERMARK_DIM_INVALID",
        ));
    }
    if text.trim().is_empty() {
        return Err(validation_error(
            "水印文字不得为空",
            "PRIVACY_WATERMARK_TEXT_REQUIRED",
        ));
    }
    let escaped = xml_escape(text);
    let tile_w = 360u32.max(width.min(640));
    let tile_h = 180u32;
    let mut svg = String::new();
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\">\n"
    ));
    svg.push_str("  <defs>\n");
    svg.push_str(&format!(
        "    <pattern id=\"purpose-watermark\" width=\"{tile_w}\" height=\"{tile_h}\" patternUnits=\"userSpaceOnUse\" patternTransform=\"rotate(-30)\">\n"
    ));
    svg.push_str(&format!(
        "      <text x=\"0\" y=\"76\" font-family=\"sans-serif\" font-size=\"28\" font-weight=\"700\" fill=\"#111111\" fill-opacity=\"0.30\">{escaped}</text>\n"
    ));
    svg.push_str(&format!(
        "      <text x=\"0\" y=\"146\" font-family=\"sans-serif\" font-size=\"28\" font-weight=\"700\" fill=\"#ffffff\" fill-opacity=\"0.24\">{escaped}</text>\n"
    ));
    svg.push_str("    </pattern>\n");
    svg.push_str("  </defs>\n");
    svg.push_str("  <rect width=\"100%\" height=\"100%\" fill=\"url(#purpose-watermark)\"/>\n");
    svg.push_str("</svg>\n");
    Ok(svg)
}

// ---------------------------------------------------------------------------
// 3. 只读 SD-JWT 披露解码器
// ---------------------------------------------------------------------------

fn b64u_decode(raw: &str) -> Result<Vec<u8>, IpcError> {
    URL_SAFE_NO_PAD
        .decode(raw.as_bytes())
        .or_else(|_| URL_SAFE.decode(raw.as_bytes()))
        .map_err(|_| {
            validation_error(
                "SD-JWT Base64URL 解码失败",
                "SD_JWT_BASE64URL_INVALID",
            )
        })
}

fn b64u_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn parse_json_object(bytes: &[u8], label: &str) -> Result<Value, IpcError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| {
        validation_error(
            format!("SD-JWT {label} JSON 解析失败"),
            "SD_JWT_JSON_INVALID",
        )
    })?;
    if !value.is_object() {
        return Err(validation_error(
            format!("SD-JWT {label} 必须为 JSON 对象"),
            "SD_JWT_JSON_INVALID",
        ));
    }
    Ok(value)
}

fn parse_jwt_segments(jwt: &str, label: &str) -> Result<(Value, Value), IpcError> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(validation_error(
            format!("SD-JWT {label} 必须为三段式 JWT"),
            "SD_JWT_JWT_INVALID",
        ));
    }
    let header_bytes = b64u_decode(parts[0])?;
    let payload_bytes = b64u_decode(parts[1])?;
    let header = parse_json_object(&header_bytes, &format!("{label} header"))?;
    let payload = parse_json_object(&payload_bytes, &format!("{label} payload"))?;
    Ok((header, payload))
}

fn collect_sd_digests(value: &Value, out: &mut Vec<String>) -> Result<(), IpcError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "_sd" {
                    if let Value::Array(items) = child {
                        for item in items {
                            if let Some(digest) = item.as_str() {
                                if out.iter().any(|existing| existing == digest) {
                                    return Err(validation_error(
                                        "SD-JWT _sd 数组存在重复摘要（违反 RFC 9901）",
                                        "SD_JWT_DUPLICATE_DIGEST",
                                    ));
                                }
                                out.push(digest.to_string());
                            }
                        }
                    }
                    continue;
                }
                if key == "..." {
                    if let Some(digest) = child.as_str() {
                        if out.iter().any(|existing| existing == digest) {
                            return Err(validation_error(
                                "SD-JWT 披露摘要存在重复（违反 RFC 9901）",
                                "SD_JWT_DUPLICATE_DIGEST",
                            ));
                        }
                        out.push(digest.to_string());
                    }
                    continue;
                }
                collect_sd_digests(child, out)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_sd_digests(item, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_sd_jwt_issuer_header(header: &Value) -> Result<(), IpcError> {
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if alg.is_empty() || alg.eq_ignore_ascii_case("none") {
        return Err(validation_error(
            "SD-JWT issuer header 禁止 alg=none 或缺失 alg（RFC 9901）",
            "SD_JWT_ALG_NONE_FORBIDDEN",
        ));
    }
    if let Some(typ_val) = header.get("typ") {
        let Some(typ_raw) = typ_val.as_str() else {
            return Err(validation_error(
                "SD-JWT issuer header typ 必须为字符串",
                "SD_JWT_TYP_INVALID",
            ));
        };
        let norm = typ_raw
            .trim()
            .to_ascii_lowercase();
        let stripped = norm.strip_prefix("application/").unwrap_or(&norm);
        if !matches!(stripped, "dc+sd-jwt" | "sd+jwt" | "vc+sd-jwt") {
            return Err(validation_error(
                format!("SD-JWT issuer header typ 不受支持: {typ_raw}"),
                "SD_JWT_TYP_INVALID",
            ));
        }
    }
    Ok(())
}

/// 只读解析 IETF SD-JWT：`<issuer_jwt>~<disc1>~<disc2>~[kb_jwt]`，按 SHA-256(disclosure) 校验 `_sd` 哈希匹配。
/// 不发起任何网络请求，不验证签名（`signature_checked` 恒为 `false`），零私钥签发能力。
pub fn decode_sd_jwt_readonly(token: &str) -> Result<SdJwtDecoded, IpcError> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(validation_error("SD-JWT 不得为空", "SD_JWT_EMPTY"));
    }
    let mut parts: Vec<&str> = trimmed.split('~').collect();
    while parts.last().map(|p| p.is_empty()).unwrap_or(false) {
        parts.pop();
    }
    if parts.is_empty() || parts[0].is_empty() {
        return Err(validation_error(
            "SD-JWT 缺少 issuer JWT",
            "SD_JWT_JWT_INVALID",
        ));
    }
    let (issuer_header, issuer_payload) = parse_jwt_segments(parts[0], "issuer")?;
    validate_sd_jwt_issuer_header(&issuer_header)?;

    let sd_alg = issuer_payload
        .get("_sd_alg")
        .and_then(Value::as_str)
        .unwrap_or("sha-256")
        .to_ascii_lowercase();
    if sd_alg != "sha-256" {
        return Err(validation_error(
            format!("SD-JWT _sd_alg 仅支持 sha-256，实际 {sd_alg}"),
            "SD_JWT_UNSUPPORTED_SD_ALG",
        ));
    }

    let mut disclosure_segments: Vec<&str> = Vec::new();
    let mut key_binding_jwt: Option<&str> = None;
    let rest = &parts[1..];
    if let Some((last, head)) = rest.split_last() {
        if !last.is_empty() && last.matches('.').count() == 2 {
            key_binding_jwt = Some(last);
            disclosure_segments.extend_from_slice(head);
        } else {
            disclosure_segments.extend_from_slice(rest);
        }
    }

    let mut expected_digests = Vec::new();
    collect_sd_digests(&issuer_payload, &mut expected_digests)?;

    let mut disclosures = Vec::with_capacity(disclosure_segments.len());
    let mut provided_digests = Vec::with_capacity(disclosure_segments.len());
    for (index, raw_segment) in disclosure_segments.iter().enumerate() {
        if raw_segment.is_empty() {
            return Err(validation_error(
                "SD-JWT 包含空 Disclosure 段",
                "SD_JWT_DISCLOSURE_INVALID",
            ));
        }
        let bytes = b64u_decode(raw_segment)?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
            validation_error(
                "SD-JWT Disclosure JSON 解析失败",
                "SD_JWT_DISCLOSURE_INVALID",
            )
        })?;
        let arr = value.as_array().ok_or_else(|| {
            validation_error(
                "SD-JWT Disclosure 必须为 JSON 数组",
                "SD_JWT_DISCLOSURE_INVALID",
            )
        })?;
        if arr.len() != 2 && arr.len() != 3 {
            return Err(validation_error(
                "SD-JWT Disclosure 数组长度必须为 2 或 3",
                "SD_JWT_DISCLOSURE_INVALID",
            ));
        }
        let salt = arr[0].as_str().ok_or_else(|| {
            validation_error(
                "SD-JWT Disclosure salt 必须为字符串",
                "SD_JWT_DISCLOSURE_INVALID",
            )
        })?;
        let (claim_name, claim_value) = if arr.len() == 3 {
            let name = arr[1].as_str().ok_or_else(|| {
                validation_error(
                    "SD-JWT Disclosure claim_name 必须为字符串",
                    "SD_JWT_DISCLOSURE_INVALID",
                )
            })?;
            (Some(name.to_string()), arr[2].clone())
        } else {
            (None, arr[1].clone())
        };
        let digest = b64u_encode(&crypto::sha256(raw_segment.as_bytes()));
        let matched = expected_digests.iter().any(|d| d == &digest);
        if !provided_digests.iter().any(|d| d == &digest) {
            provided_digests.push(digest.clone());
        }
        disclosures.push(SdJwtDisclosureView {
            index,
            digest_b64u: digest,
            matched,
            salt: salt.to_string(),
            claim_name,
            claim_value,
        });
    }

    let unmatched_digests: Vec<String> = expected_digests
        .iter()
        .filter(|digest| !provided_digests.iter().any(|provided| &provided == digest))
        .cloned()
        .collect();
    let matched_disclosure_count = disclosures.iter().filter(|d| d.matched).count();
    let unmatched_disclosure_count = disclosures.len() - matched_disclosure_count;
    let all_disclosures_matched = unmatched_disclosure_count == 0;
    let all_digests_matched = unmatched_digests.is_empty();

    let (key_binding_present, key_binding_header, key_binding_payload) = match key_binding_jwt {
        Some(kb) => {
            let (kb_header, kb_payload) = parse_jwt_segments(kb, "key_binding")?;
            (true, Some(kb_header), Some(kb_payload))
        }
        None => (false, None, None),
    };

    Ok(SdJwtDecoded {
        issuer_header,
        issuer_payload,
        disclosures,
        expected_digests,
        unmatched_digests,
        matched_disclosure_count,
        unmatched_disclosure_count,
        all_disclosures_matched,
        all_digests_matched,
        key_binding_present,
        key_binding_header,
        key_binding_payload,
        sd_alg,
        signature_checked: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_solid_bmp(width: u32, height: u32) -> Vec<u8> {
        let rgba = vec![240u8; (width * height * 4) as usize];
        encode_bmp_24_rgba(width, height, &rgba).unwrap()
    }

    #[test]
    fn watermark_irreversibly_modifies_bmp_pixels_and_encodes_valid_png() {
        let bmp = sample_solid_bmp(160, 120);
        let (watermarked, outcome) = apply_diagonal_watermark_bmp(&bmp, "KYC ONLY 2026-12-20").unwrap();
        assert_eq!(outcome.width, 160);
        assert_eq!(outcome.height, 120);
        assert!(outcome.modified_pixels > 300, "modified={}", outcome.modified_pixels);
        assert_ne!(watermarked, bmp, "像素矩阵必须被不可逆写入");
        assert_eq!(&watermarked[..2], b"BM");

        let (w, h, rgba) = decode_bmp_rgba(&watermarked).unwrap();
        assert_eq!((w, h), (160, 120));
        // 至少存在被写入的深色高对比像素（亮底写深色 18,18,18）。
        let dark = rgba
            .chunks_exact(4)
            .filter(|px| px[0] == 18 && px[1] == 18 && px[2] == 18)
            .count();
        assert!(dark > 100, "dark watermark pixels={dark}");

        let (canvas, modified) = build_watermarked_canvas_rgba(160, 120, "仅供实名核验 · 他用无效").unwrap();
        assert!(modified > 100);
        let png = encode_png_rgba(160, 120, &canvas).unwrap();
        let stripped = strip_png_metadata(&png).unwrap();
        assert_eq!(stripped.format, "png");
        assert_eq!(stripped.bytes, png);
        assert!(stripped.removed_items.is_empty());
    }

    #[test]
    fn watermark_svg_is_self_contained_and_escapes_text() {
        let svg = render_watermark_svg(800, 600, "仅供 <实名> 核验 & 2026-12-20 · 他用无效").unwrap();
        assert!(svg.contains("patternTransform=\"rotate(-30)\""));
        assert!(svg.contains("&lt;实名&gt;"));
        assert!(svg.contains("&amp;"));
        assert!(svg.contains("他用无效"));
        assert!(!svg.contains("<script"));
        assert!(!svg.contains("href="));
        assert!(!svg.contains("url(http"));
    }

    #[test]
    fn png_decode_and_overlay_alpha_composite_are_irreversible() {
        let mut base = vec![255u8; 40 * 30 * 4];
        let overlay_png = encode_png_rgba(40, 30, &{
            let mut ov = vec![0u8; 40 * 30 * 4];
            for i in 0..(40 * 30) {
                ov[i * 4] = 20;
                ov[i * 4 + 1] = 20;
                ov[i * 4 + 2] = 20;
                ov[i * 4 + 3] = if i % 7 == 0 { 128 } else { 0 };
            }
            ov
        })
        .unwrap();
        let (w, h, mut decoded) = decode_png_rgba(&overlay_png).unwrap();
        assert_eq!((w, h), (40, 30));
        assert_eq!(decoded.len(), 40 * 30 * 4);
        let modified =
            composite_watermark_overlay_rgba(40, 30, &mut base, &overlay_png).unwrap();
        assert!(modified > 50, "modified={modified}");
        assert_ne!(base, vec![255u8; 40 * 30 * 4]);

        // 全透明蒙版必须拒收防绕过
        let empty_png = encode_png_rgba(4, 4, &vec![0u8; 4 * 4 * 4]).unwrap();
        let mut tiny = vec![255u8; 4 * 4 * 4];
        let err = composite_watermark_overlay_rgba(4, 4, &mut tiny, &empty_png).unwrap_err();
        assert!(err.detail.as_deref().unwrap_or("").contains("PRIVACY_WATERMARK_OVERLAY_EMPTY"));
        decoded.clear();
    }

    #[test]
    fn png_decode_rejects_pixel_bomb_dimensions() {
        // 手工构造声明 9000×8000 的 IHDR（72M 像素 > 25M 上限），必须在分配前拒收
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&9000u32.to_be_bytes());
        ihdr.extend_from_slice(&8000u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        let mut png = Vec::new();
        png.extend_from_slice(PNG_SIGNATURE);
        write_png_chunk(&mut png, b"IHDR", &ihdr);
        write_png_chunk(&mut png, b"IDAT", &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
        write_png_chunk(&mut png, b"IEND", &[]);
        let err = decode_png_rgba(&png).unwrap_err();
        assert!(
            err.detail
                .as_deref()
                .unwrap_or("")
                .contains("PRIVACY_IMAGE_DIM_EXCEEDED"),
            "detail={:?}",
            err.detail
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_gdi_cjk_watermark_rasterizes_antialiased_strokes_not_blocks() {
        let a = rasterize_system_cjk_watermark_rgba(360, 220, "仅供实名核验").unwrap();
        let b = rasterize_system_cjk_watermark_rgba(360, 220, "他用无效2026").unwrap();
        let count_a = a.chunks_exact(4).filter(|p| p[3] > 0).count();
        let count_b = b.chunks_exact(4).filter(|p| p[3] > 0).count();
        assert!(count_a > 120 && count_a < 360 * 220 / 2, "count_a={count_a}");
        assert!(count_b > 120 && count_b < 360 * 220 / 2, "count_b={count_b}");
        let mut levels_a = std::collections::BTreeSet::new();
        for p in a.chunks_exact(4) {
            if p[3] > 0 {
                levels_a.insert(p[3]);
            }
        }
        assert!(
            levels_a.len() >= 4,
            "中文抗锯齿灰阶不足（疑似方块字形）: levels={}",
            levels_a.len()
        );
        assert_ne!(a, b, "不同中文水印文字必须产生不同笔画像素");
    }

    #[cfg(windows)]
    #[test]
    fn jpeg_exif_is_stripped_then_wic_decoded_and_overlaid() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;
        // 1×1 最小合法 JPEG；再手工插入 APP1 Exif 段验证剥离 + WIC 解码 + 蒙版合成闭环
        let minimal = STANDARD
            .decode("/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AVN//2Q==")
            .unwrap();
        let mut with_exif = Vec::new();
        with_exif.extend_from_slice(&minimal[..2]);
        with_exif.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x12]);
        with_exif.extend_from_slice(b"Exif\0\0GPS-SECRET");
        with_exif.extend_from_slice(&minimal[2..]);
        let stripped = strip_jpeg_metadata(&with_exif).unwrap();
        assert!(stripped.removed_items.iter().any(|item| item.starts_with("APP1")));
        let (format, w, h, rgba) = decode_image_rgba(&with_exif).unwrap();
        assert_eq!(format, "jpeg");
        assert_eq!((w, h), (1, 1));
        assert_eq!(rgba.len(), 4);

        let overlay = encode_png_rgba(1, 1, &[220, 0, 0, 160]).unwrap();
        let (out_png, outcome) =
            apply_diagonal_watermark_image(&with_exif, "", Some(&overlay)).unwrap();
        assert_eq!(&out_png[..8], PNG_SIGNATURE);
        assert_eq!((outcome.width, outcome.height), (1, 1));
        assert_eq!(outcome.modified_pixels, 1);
        let (dw, dh, out_rgba) = decode_png_rgba(&out_png).unwrap();
        assert_eq!((dw, dh), (1, 1));
        assert!(out_rgba[0] > 20, "红色蒙版应不可逆混入底图: {out_rgba:?}");
    }

    #[test]
    fn unified_png_entry_uses_overlay_or_headless_glyph_fallback() {
        let base = encode_png_rgba(120, 90, &vec![245u8; 120 * 90 * 4]).unwrap();
        let (out_no_overlay, outcome) =
            apply_diagonal_watermark_image(&base, "仅供核验 2026", None).unwrap();
        assert!(outcome.modified_pixels > 100, "modified={}", outcome.modified_pixels);
        assert_eq!(&out_no_overlay[..8], PNG_SIGNATURE);
        let stripped = strip_png_metadata(&out_no_overlay).unwrap();
        assert!(stripped.removed_items.is_empty(), "输出 PNG 不得含元数据");
        assert_eq!(stripped.bytes, out_no_overlay);
    }

    #[test]
    fn aud_v26_35_bmp_enforces_unified_8192_and_25m_pixel_cap() {
        let mut hdr = vec![0u8; 54];
        hdr[0..2].copy_from_slice(b"BM");
        hdr[10..14].copy_from_slice(&54u32.to_le_bytes());
        hdr[14..18].copy_from_slice(&40u32.to_le_bytes());
        hdr[18..22].copy_from_slice(&9000i32.to_le_bytes());
        hdr[22..26].copy_from_slice(&1i32.to_le_bytes());
        hdr[26..28].copy_from_slice(&1u16.to_le_bytes());
        hdr[28..30].copy_from_slice(&24u16.to_le_bytes());
        let err = decode_bmp_rgba(&hdr).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);

        // 8192 x 4000 = 32,768,000 > 25,000,000 pixel cap
        hdr[18..22].copy_from_slice(&8192i32.to_le_bytes());
        hdr[22..26].copy_from_slice(&4000i32.to_le_bytes());
        let err2 = decode_bmp_rgba(&hdr).unwrap_err();
        assert_eq!(err2.code, IpcErrorCode::ValidationFailed);
    }
}
