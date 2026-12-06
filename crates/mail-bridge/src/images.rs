//! Raster image magic-byte validation, dimension parsing and animation-frame
//! pixel accounting. No external image or XML crate is used.
//!
//! Accepted formats: PNG (including APNG frame count), JPEG, GIF87a/GIF89a and
//! WebP (including animated ANMF frames). SVG, XML/HTML and unknown payloads
//! are always rejected — `Content-Type` is never trusted.

pub const MAX_IMAGE_DIMENSION: u32 = 8192;
pub const MAX_BATCH_FRAME_PIXELS: u64 = 32_000_000;
pub const MAX_REMOTE_IMAGES: usize = 20;

/// Position-based hard cap: the 21st requested slot is rejected without any
/// network attempt.
pub fn is_slot_within_cap(position: usize) -> bool {
    position < MAX_REMOTE_IMAGES
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageInfo {
    pub mime: &'static str,
    pub width: u32,
    pub height: u32,
    pub frame_count: u64,
    pub frame_pixels: u64,
}

pub fn inspect(bytes: &[u8]) -> Result<ImageInfo, String> {
    let trimmed = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .map(|start| &bytes[start..])
        .unwrap_or(bytes);
    let lower_prefix = String::from_utf8_lossy(&trimmed[..trimmed.len().min(64)]).to_ascii_lowercase();
    if lower_prefix.starts_with("<svg")
        || lower_prefix.starts_with("<?xml")
        || lower_prefix.starts_with("<!doctype")
    {
        return Err("svg_rejected".to_string());
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        inspect_png(bytes)
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        inspect_jpeg(bytes)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        inspect_gif(bytes)
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        inspect_webp(bytes)
    } else {
        Err("unsupported_format".to_string())
    }
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), String> {
    if width == 0 || height == 0 || width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION {
        return Err("dimension_out_of_range".to_string());
    }
    Ok(())
}

fn checked_frame_pixels(width: u32, height: u32, frames: u64) -> Result<u64, String> {
    (width as u64)
        .checked_mul(height as u64)
        .and_then(|pixels| pixels.checked_mul(frames))
        .ok_or_else(|| "pixel_budget_overflow".to_string())
}

fn be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes(slice.try_into().ok()?))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn le_u24(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 3)?;
    Some(
        slice[0] as u32 | ((slice[1] as u32) << 8) | ((slice[2] as u32) << 16),
    )
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes(slice.try_into().ok()?))
}

fn inspect_png(bytes: &[u8]) -> Result<ImageInfo, String> {
    if bytes.len() < 33 {
        return Err("truncated_image".to_string());
    }
    if &bytes[12..16] != b"IHDR" || be_u32(bytes, 8) != Some(13) {
        return Err("png_ihdr_invalid".to_string());
    }
    let width = be_u32(bytes, 16).ok_or_else(|| "truncated_image".to_string())?;
    let height = be_u32(bytes, 20).ok_or_else(|| "truncated_image".to_string())?;
    validate_dimensions(width, height)?;

    let mut offset = 8usize;
    let mut frame_count = 1u64;
    let mut saw_idat = false;
    let mut saw_iend = false;
    while offset + 12 <= bytes.len() {
        let length = be_u32(bytes, offset).ok_or_else(|| "truncated_image".to_string())? as usize;
        let chunk_type = bytes
            .get(offset + 4..offset + 8)
            .ok_or_else(|| "truncated_image".to_string())?;
        let data_start = offset + 8;
        let data_end = data_start
            .checked_add(length)
            .ok_or_else(|| "truncated_image".to_string())?;
        if data_end + 4 > bytes.len() {
            return Err("truncated_image".to_string());
        }
        match chunk_type {
            b"acTL" => {
                if length < 8 {
                    return Err("png_actl_invalid".to_string());
                }
                let frames = be_u32(bytes, data_start).ok_or_else(|| "png_actl_invalid".to_string())?;
                if frames == 0 {
                    return Err("png_actl_invalid".to_string());
                }
                frame_count = frames as u64;
            }
            b"IDAT" => saw_idat = true,
            b"IEND" => {
                saw_iend = true;
                break;
            }
            _ => {}
        }
        offset = data_end + 4;
    }
    if !saw_idat || !saw_iend {
        return Err("truncated_image".to_string());
    }
    let frame_pixels = checked_frame_pixels(width, height, frame_count)?;
    Ok(ImageInfo {
        mime: "image/png",
        width,
        height,
        frame_count,
        frame_pixels,
    })
}

fn inspect_jpeg(bytes: &[u8]) -> Result<ImageInfo, String> {
    if bytes.len() < 4 {
        return Err("truncated_image".to_string());
    }
    let mut offset = 2usize;
    let mut dimensions: Option<(u32, u32)> = None;
    let mut saw_sos = false;
    let mut saw_eoi = false;
    while offset + 1 < bytes.len() {
        if bytes[offset] != 0xFF {
            return Err("jpeg_marker_invalid".to_string());
        }
        let mut marker_offset = offset + 1;
        while marker_offset < bytes.len() && bytes[marker_offset] == 0xFF {
            marker_offset += 1;
        }
        let marker = *bytes
            .get(marker_offset)
            .ok_or_else(|| "truncated_image".to_string())?;
        offset = marker_offset + 1;
        match marker {
            0xD8 => {}
            0xD9 => {
                saw_eoi = true;
                break;
            }
            0x01 | 0xD0..=0xD7 => {}
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                if offset + 7 > bytes.len() {
                    return Err("truncated_image".to_string());
                }
                let height = u16::from_be_bytes([bytes[offset + 3], bytes[offset + 4]]) as u32;
                let width = u16::from_be_bytes([bytes[offset + 5], bytes[offset + 6]]) as u32;
                validate_dimensions(width, height)?;
                dimensions = Some((width, height));
                let segment_len = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
                if segment_len < 2 || offset + segment_len > bytes.len() {
                    return Err("truncated_image".to_string());
                }
                offset += segment_len;
            }
            0xDA => {
                saw_sos = true;
                saw_eoi = bytes
                    .windows(2)
                    .any(|window| window == [0xFF, 0xD9]);
                break;
            }
            _ => {
                if offset + 2 > bytes.len() {
                    return Err("truncated_image".to_string());
                }
                let segment_len =
                    u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
                if segment_len < 2 || offset + segment_len > bytes.len() {
                    return Err("truncated_image".to_string());
                }
                offset += segment_len;
            }
        }
    }
    let (width, height) = dimensions.ok_or_else(|| "jpeg_sof_missing".to_string())?;
    if !saw_sos || !saw_eoi {
        return Err("truncated_image".to_string());
    }
    let frame_pixels = checked_frame_pixels(width, height, 1)?;
    Ok(ImageInfo {
        mime: "image/jpeg",
        width,
        height,
        frame_count: 1,
        frame_pixels,
    })
}

fn skip_gif_sub_blocks(bytes: &[u8], mut offset: usize) -> Result<usize, String> {
    loop {
        let size = *bytes
            .get(offset)
            .ok_or_else(|| "truncated_image".to_string())? as usize;
        offset += 1;
        if size == 0 {
            return Ok(offset);
        }
        offset = offset
            .checked_add(size)
            .ok_or_else(|| "truncated_image".to_string())?;
        if offset > bytes.len() {
            return Err("truncated_image".to_string());
        }
    }
}

fn inspect_gif(bytes: &[u8]) -> Result<ImageInfo, String> {
    if bytes.len() < 13 {
        return Err("truncated_image".to_string());
    }
    let width = le_u16(bytes, 6).ok_or_else(|| "truncated_image".to_string())? as u32;
    let height = le_u16(bytes, 8).ok_or_else(|| "truncated_image".to_string())? as u32;
    validate_dimensions(width, height)?;
    let packed = bytes[10];
    let mut offset = 13usize;
    if packed & 0x80 != 0 {
        let table_entries = 3usize
            .checked_mul(1usize << ((packed & 0x07) + 1))
            .ok_or_else(|| "gif_color_table_invalid".to_string())?;
        offset = offset
            .checked_add(table_entries)
            .ok_or_else(|| "truncated_image".to_string())?;
        if offset > bytes.len() {
            return Err("truncated_image".to_string());
        }
    }

    let mut frame_count = 0u64;
    let mut frame_pixels = 0u64;
    let mut saw_trailer = false;
    while offset < bytes.len() {
        match bytes[offset] {
            0x3B => {
                saw_trailer = true;
                break;
            }
            0x21 => {
                offset += 1;
                let _label = *bytes
                    .get(offset)
                    .ok_or_else(|| "truncated_image".to_string())?;
                offset += 1;
                offset = skip_gif_sub_blocks(bytes, offset)?;
            }
            0x2C => {
                if offset + 10 > bytes.len() {
                    return Err("truncated_image".to_string());
                }
                let frame_width =
                    le_u16(bytes, offset + 5).ok_or_else(|| "truncated_image".to_string())?
                        as u32;
                let frame_height =
                    le_u16(bytes, offset + 7).ok_or_else(|| "truncated_image".to_string())?
                        as u32;
                validate_dimensions(frame_width, frame_height)?;
                let local_packed = bytes[offset + 9];
                let mut cursor = offset + 10;
                if local_packed & 0x80 != 0 {
                    let table_entries = 3usize
                        .checked_mul(1usize << ((local_packed & 0x07) + 1))
                        .ok_or_else(|| "gif_color_table_invalid".to_string())?;
                    cursor = cursor
                        .checked_add(table_entries)
                        .ok_or_else(|| "truncated_image".to_string())?;
                    if cursor > bytes.len() {
                        return Err("truncated_image".to_string());
                    }
                }
                // LZW minimum code size, then data sub-blocks.
                let lzw_min = *bytes
                    .get(cursor)
                    .ok_or_else(|| "truncated_image".to_string())?;
                if lzw_min == 0 {
                    return Err("gif_lzw_invalid".to_string());
                }
                offset = skip_gif_sub_blocks(bytes, cursor + 1)?;
                frame_count += 1;
                // 每帧解码后都必须铺满逻辑画布，预算按画布面积计而非局部子帧。
                let full_canvas_pixels = (width as u64)
                    .checked_mul(height as u64)
                    .ok_or_else(|| "pixel_budget_overflow".to_string())?;
                frame_pixels = frame_pixels
                    .checked_add(full_canvas_pixels)
                    .ok_or_else(|| "pixel_budget_overflow".to_string())?;
            }
            _ => return Err("gif_block_invalid".to_string()),
        }
    }
    if !saw_trailer || frame_count == 0 {
        return Err("truncated_image".to_string());
    }
    Ok(ImageInfo {
        mime: "image/gif",
        width,
        height,
        frame_count,
        frame_pixels,
    })
}

fn inspect_webp(bytes: &[u8]) -> Result<ImageInfo, String> {
    if bytes.len() < 20 {
        return Err("truncated_image".to_string());
    }
    let riff_size = le_u32(bytes, 4).ok_or_else(|| "truncated_image".to_string())? as usize;
    let expected = riff_size.saturating_add(8);
    if expected > bytes.len() {
        return Err("truncated_image".to_string());
    }

    let mut offset = 12usize;
    let mut canvas: Option<(u32, u32)> = None;
    let mut animated = false;
    let mut saw_anim_chunk = false;
    let mut frame_count = 0u64;
    let mut frame_pixels = 0u64;
    let mut static_dims: Option<(u32, u32)> = None;
    while offset + 8 <= expected {
        let fourcc = &bytes[offset..offset + 4];
        let length =
            le_u32(bytes, offset + 4).ok_or_else(|| "truncated_image".to_string())? as usize;
        let data_start = offset + 8;
        let data_end = data_start
            .checked_add(length)
            .ok_or_else(|| "truncated_image".to_string())?;
        if data_end > expected {
            return Err("truncated_image".to_string());
        }
        match fourcc {
            b"VP8X" => {
                if length < 10 {
                    return Err("webp_vp8x_invalid".to_string());
                }
                animated = bytes[data_start] & 0x02 != 0;
                let width = le_u24(bytes, data_start + 4)
                    .ok_or_else(|| "webp_vp8x_invalid".to_string())?
                    + 1;
                let height = le_u24(bytes, data_start + 7)
                    .ok_or_else(|| "webp_vp8x_invalid".to_string())?
                    + 1;
                validate_dimensions(width, height)?;
                canvas = Some((width, height));
            }
            b"ANIM" => saw_anim_chunk = true,
            b"ANMF" => {
                if length < 16 {
                    return Err("webp_anmf_invalid".to_string());
                }
                let frame_width = le_u24(bytes, data_start + 6)
                    .ok_or_else(|| "webp_anmf_invalid".to_string())?
                    + 1;
                let frame_height = le_u24(bytes, data_start + 9)
                    .ok_or_else(|| "webp_anmf_invalid".to_string())?
                    + 1;
                validate_dimensions(frame_width, frame_height)?;
                let (canvas_width, canvas_height) = canvas
                    .ok_or_else(|| "webp_anmf_canvas_missing".to_string())?;
                frame_count += 1;
                // ANMF 仅为画布上的局部子帧；解码像素按完整 VP8X 画布累计。
                let full_canvas_pixels = (canvas_width as u64)
                    .checked_mul(canvas_height as u64)
                    .ok_or_else(|| "pixel_budget_overflow".to_string())?;
                frame_pixels = frame_pixels
                    .checked_add(full_canvas_pixels)
                    .ok_or_else(|| "pixel_budget_overflow".to_string())?;
            }
            b"VP8 " => {
                if length < 10 {
                    return Err("webp_vp8_invalid".to_string());
                }
                if &bytes[data_start + 3..data_start + 6] != b"\x9d\x01\x2a" {
                    return Err("webp_vp8_invalid".to_string());
                }
                let width = (le_u16(bytes, data_start + 6)
                    .ok_or_else(|| "webp_vp8_invalid".to_string())?
                    & 0x3fff) as u32;
                let height = (le_u16(bytes, data_start + 8)
                    .ok_or_else(|| "webp_vp8_invalid".to_string())?
                    & 0x3fff) as u32;
                validate_dimensions(width, height)?;
                static_dims = Some((width, height));
            }
            b"VP8L" => {
                if length < 5 || bytes[data_start] != 0x2F {
                    return Err("webp_vp8l_invalid".to_string());
                }
                let b1 = bytes[data_start + 1] as u32;
                let b2 = bytes[data_start + 2] as u32;
                let b3 = bytes[data_start + 3] as u32;
                let b4 = bytes[data_start + 4] as u32;
                let width = 1 + ((b1 | (b2 << 8)) & 0x3fff);
                let height = 1 + ((((b2 >> 6) | (b3 << 2) | (b4 << 10)) & 0x3fff));
                validate_dimensions(width, height)?;
                static_dims = Some((width, height));
            }
            _ => {}
        }
        offset = data_end + (length & 1);
    }

    let (width, height) = canvas
        .or(static_dims)
        .ok_or_else(|| "webp_dimensions_missing".to_string())?;
    if animated {
        if !saw_anim_chunk || frame_count == 0 {
            return Err("webp_animation_invalid".to_string());
        }
    } else {
        frame_count = 1;
        frame_pixels = (width as u64)
            .checked_mul(height as u64)
            .ok_or_else(|| "pixel_budget_overflow".to_string())?;
    }
    Ok(ImageInfo {
        mime: "image/webp",
        width,
        height,
        frame_count,
        frame_pixels,
    })
}

/// Enforce the email-batch cumulative animation-frame pixel budget.
pub fn check_batch_pixel_budget(current: u64, info: &ImageInfo) -> Result<u64, String> {
    let total = current
        .checked_add(info.frame_pixels)
        .ok_or_else(|| "pixel_budget_overflow".to_string())?;
    if total > MAX_BATCH_FRAME_PIXELS {
        return Err("pixel_budget_exceeded".to_string());
    }
    Ok(total)
}

/// Enforce the email-batch cumulative decoded byte budget (8 MiB).
pub const MAX_BATCH_BYTES: u64 = 8 * 1024 * 1024;

pub fn check_batch_bytes(current: u64, next: u64) -> Result<u64, String> {
    let total = current
        .checked_add(next)
        .ok_or_else(|| "batch_bytes_overflow".to_string())?;
    if total > MAX_BATCH_BYTES {
        return Err("batch_bytes_exceeded".to_string());
    }
    Ok(total)
}

pub fn data_uri(mime: &str, bytes: &[u8]) -> String {
    format!("data:{mime};base64,{}", crate::protocol::base64_encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(width: u32, height: u32, actl_frames: Option<u32>) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut push_chunk = |kind: &[u8; 4], data: &[u8]| {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            out.extend_from_slice(&[0, 0, 0, 0]);
        };
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_chunk(b"IHDR", &ihdr);
        if let Some(frames) = actl_frames {
            let mut actl = Vec::new();
            actl.extend_from_slice(&frames.to_be_bytes());
            actl.extend_from_slice(&0u32.to_be_bytes());
            push_chunk(b"acTL", &actl);
        }
        push_chunk(b"IDAT", &[1, 2, 3]);
        push_chunk(b"IEND", &[]);
        out
    }

    fn gif(width: u16, height: u16, frames: usize) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0]);
        for _ in 0..frames {
            out.push(0x2C);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&width.to_le_bytes());
            out.extend_from_slice(&height.to_le_bytes());
            out.push(0);
            out.push(2); // LZW min code size
            out.push(1); // sub-block length
            out.push(0);
            out.push(0); // block terminator
        }
        out.push(0x3B);
        out
    }

    fn gif_with_subframes(
        canvas_width: u16,
        canvas_height: u16,
        frame_width: u16,
        frame_height: u16,
        frames: usize,
    ) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend_from_slice(&canvas_width.to_le_bytes());
        out.extend_from_slice(&canvas_height.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0]);
        for _ in 0..frames {
            out.push(0x2C);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&frame_width.to_le_bytes());
            out.extend_from_slice(&frame_height.to_le_bytes());
            out.push(0);
            out.push(2);
            out.push(1);
            out.push(0);
            out.push(0);
        }
        out.push(0x3B);
        out
    }

    fn webp_anim_with_subframes(
        canvas_width: u32,
        canvas_height: u32,
        frame_width: u32,
        frame_height: u32,
        frames: u32,
    ) -> Vec<u8> {
        let mut chunks = Vec::new();
        let mut vp8x = vec![0x02, 0, 0, 0];
        vp8x.push((canvas_width - 1) as u8);
        vp8x.push(((canvas_width - 1) >> 8) as u8);
        vp8x.push(((canvas_width - 1) >> 16) as u8);
        vp8x.push((canvas_height - 1) as u8);
        vp8x.push(((canvas_height - 1) >> 8) as u8);
        vp8x.push(((canvas_height - 1) >> 16) as u8);
        chunks.extend_from_slice(b"VP8X");
        chunks.extend_from_slice(&(vp8x.len() as u32).to_le_bytes());
        chunks.extend_from_slice(&vp8x);
        chunks.extend_from_slice(b"ANIM");
        chunks.extend_from_slice(&6u32.to_le_bytes());
        chunks.extend_from_slice(&[0; 6]);
        for _ in 0..frames {
            let mut anmf = vec![0; 16];
            anmf[6] = (frame_width - 1) as u8;
            anmf[7] = ((frame_width - 1) >> 8) as u8;
            anmf[8] = ((frame_width - 1) >> 16) as u8;
            anmf[9] = (frame_height - 1) as u8;
            anmf[10] = ((frame_height - 1) >> 8) as u8;
            anmf[11] = ((frame_height - 1) >> 16) as u8;
            chunks.extend_from_slice(b"ANMF");
            chunks.extend_from_slice(&(anmf.len() as u32).to_le_bytes());
            chunks.extend_from_slice(&anmf);
        }
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&((chunks.len() + 4) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(&chunks);
        out
    }

    fn webp_anim(width: u32, height: u32, frames: u32) -> Vec<u8> {
        let mut chunks = Vec::new();
        let mut vp8x = vec![0x02, 0, 0, 0];
        vp8x.push((width - 1) as u8);
        vp8x.push(((width - 1) >> 8) as u8);
        vp8x.push(((width - 1) >> 16) as u8);
        vp8x.push((height - 1) as u8);
        vp8x.push(((height - 1) >> 8) as u8);
        vp8x.push(((height - 1) >> 16) as u8);
        chunks.extend_from_slice(b"VP8X");
        chunks.extend_from_slice(&(vp8x.len() as u32).to_le_bytes());
        chunks.extend_from_slice(&vp8x);
        chunks.extend_from_slice(b"ANIM");
        chunks.extend_from_slice(&6u32.to_le_bytes());
        chunks.extend_from_slice(&[0; 6]);
        for _ in 0..frames {
            let mut anmf = vec![0; 16];
            anmf[6] = (width - 1) as u8;
            anmf[7] = ((width - 1) >> 8) as u8;
            anmf[8] = ((width - 1) >> 16) as u8;
            anmf[9] = (height - 1) as u8;
            anmf[10] = ((height - 1) >> 8) as u8;
            anmf[11] = ((height - 1) >> 16) as u8;
            chunks.extend_from_slice(b"ANMF");
            chunks.extend_from_slice(&(anmf.len() as u32).to_le_bytes());
            chunks.extend_from_slice(&anmf);
        }
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&((chunks.len() + 4) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(&chunks);
        out
    }

    fn jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00];
        out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 0x08]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01]);
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x02]);
        out.extend_from_slice(&[0x00, 0xFF, 0xD9]);
        out
    }

    #[test]
    fn accepts_png_jpeg_gif_webp_and_sniffs_magic() {
        assert_eq!(inspect(&png(10, 20, None)).unwrap().mime, "image/png");
        assert_eq!(inspect(&jpeg(10, 20)).unwrap().mime, "image/jpeg");
        assert_eq!(inspect(&gif(10, 20, 1)).unwrap().mime, "image/gif");
        assert_eq!(
            inspect(&webp_anim(10, 20, 2)).unwrap().mime,
            "image/webp"
        );
    }

    #[test]
    fn svg_and_unknown_formats_are_hard_rejected() {
        assert_eq!(
            inspect(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>").unwrap_err(),
            "svg_rejected"
        );
        assert_eq!(
            inspect(b"<?xml version=\"1.0\"?><svg/>").unwrap_err(),
            "svg_rejected"
        );
        assert_eq!(inspect(b"hello").unwrap_err(), "unsupported_format");
    }

    #[test]
    fn dimension_boundary_is_8192_and_zero_is_rejected() {
        assert!(validate_dimensions(8192, 8192).is_ok());
        assert!(validate_dimensions(8193, 1).is_err());
        assert!(validate_dimensions(1, 8193).is_err());
        assert!(validate_dimensions(0, 1).is_err());
        assert!(validate_dimensions(1, 0).is_err());
    }

    #[test]
    fn animation_pixel_bombs_are_capped_across_batch() {
        let first = inspect(&gif(4000, 4000, 1)).unwrap();
        let total = check_batch_pixel_budget(0, &first).unwrap();
        assert_eq!(total, 16_000_000);
        let second = inspect(&gif(4000, 4000, 1)).unwrap();
        let total = check_batch_pixel_budget(total, &second).unwrap();
        assert_eq!(total, 32_000_000);
        let third = inspect(&gif(1, 1, 1)).unwrap();
        assert_eq!(
            check_batch_pixel_budget(total, &third).unwrap_err(),
            "pixel_budget_exceeded"
        );
    }

    #[test]
    fn gif_and_animated_webp_budget_must_use_full_canvas_not_subframes() {
        let gif = inspect(&gif_with_subframes(4000, 4000, 10, 10, 3)).unwrap();
        assert_eq!(gif.frame_count, 3);
        assert_eq!(gif.frame_pixels, 48_000_000);
        assert_eq!(
            check_batch_pixel_budget(0, &gif).unwrap_err(),
            "pixel_budget_exceeded"
        );

        let webp = inspect(&webp_anim_with_subframes(4000, 4000, 10, 10, 3)).unwrap();
        assert_eq!(webp.frame_count, 3);
        assert_eq!(webp.frame_pixels, 48_000_000);
        assert_eq!(
            check_batch_pixel_budget(0, &webp).unwrap_err(),
            "pixel_budget_exceeded"
        );
    }

    #[test]
    fn animated_webp_frame_count_accumulates() {
        let info = inspect(&webp_anim(2000, 2000, 3)).unwrap();
        assert_eq!(info.frame_count, 3);
        assert_eq!(info.frame_pixels, 12_000_000);
        let info = inspect(&webp_anim(4000, 4000, 3)).unwrap();
        assert_eq!(info.frame_pixels, 48_000_000);
    }

    #[test]
    fn apng_frame_count_is_parsed() {
        let info = inspect(&png(100, 100, Some(4))).unwrap();
        assert_eq!(info.frame_count, 4);
        assert_eq!(info.frame_pixels, 40_000);
    }

    #[test]
    fn batch_byte_cap_is_exact_eight_mib() {
        assert_eq!(check_batch_bytes(0, MAX_BATCH_BYTES).unwrap(), MAX_BATCH_BYTES);
        assert_eq!(
            check_batch_bytes(MAX_BATCH_BYTES, 0).unwrap(),
            MAX_BATCH_BYTES
        );
        assert_eq!(
            check_batch_bytes(MAX_BATCH_BYTES, 1).unwrap_err(),
            "batch_bytes_exceeded"
        );
    }

    #[test]
    fn remote_image_slot_cap_is_twenty_with_twenty_first_rejected() {
        assert!(is_slot_within_cap(0));
        assert!(is_slot_within_cap(19));
        assert!(!is_slot_within_cap(20));
        assert!(!is_slot_within_cap(21));
    }

    #[test]
    fn truncated_images_are_rejected() {
        let valid = png(10, 10, None);
        assert_eq!(
            inspect(&valid[..valid.len() - 6]).unwrap_err(),
            "truncated_image"
        );
        assert_eq!(inspect(&jpeg(10, 10)[..12]).unwrap_err(), "truncated_image");
        assert_eq!(inspect(&gif(10, 10, 1)[..20]).unwrap_err(), "truncated_image");
    }
}
