type AnyCanvas = OffscreenCanvas | HTMLCanvasElement;
type AnyCtx = OffscreenCanvasRenderingContext2D | CanvasRenderingContext2D;
const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
export const MAX_WATERMARK_DIM = 8192;
export const MAX_WATERMARK_PIXELS = 25_000_000;

function assertSafeDimensions(width: number, height: number, errMsg: string): void {
  if (
    !Number.isFinite(width) ||
    !Number.isFinite(height) ||
    width <= 0 ||
    height <= 0 ||
    width > MAX_WATERMARK_DIM ||
    height > MAX_WATERMARK_DIM ||
    width * height > MAX_WATERMARK_PIXELS
  ) {
    throw new Error(errMsg);
  }
}

export function readPngDimensions(bytes: Uint8Array): { width: number; height: number } | null {
  if (bytes.length < 24) return null;
  for (let i = 0; i < 8; i++) if (bytes[i] !== PNG_SIG[i]) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const width = view.getUint32(16, false);
  const height = view.getUint32(20, false);
  return width > 0 && height > 0 ? { width, height } : null;
}

export function readImageHeaderDimensions(bytes: Uint8Array): { width: number; height: number } | null {
  const png = readPngDimensions(bytes);
  if (png) return png;
  // BMP (BM + BITMAPINFOHEADER)
  if (bytes.length >= 26 && bytes[0] === 0x42 && bytes[1] === 0x4d) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const width = view.getInt32(18, true);
    const height = Math.abs(view.getInt32(22, true));
    return width > 0 && height > 0 ? { width, height } : null;
  }
  // JPEG SOF0..SOF15 (excluding DHT=0xC4, JPG=0xC8, DAC=0xCC)
  if (bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset + 4 <= bytes.length) {
      if (bytes[offset] !== 0xff) break;
      while (offset < bytes.length && bytes[offset] === 0xff) offset++;
      if (offset >= bytes.length) break;
      const marker = bytes[offset++];
      if (marker === 0xd9 || marker === 0xda) break;
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
      if (offset + 2 > bytes.length) break;
      const segLen = (bytes[offset] << 8) | bytes[offset + 1];
      if (segLen < 2 || offset + segLen > bytes.length) break;
      const isSof =
        marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
      if (isSof && segLen >= 7) {
        const height = (bytes[offset + 3] << 8) | bytes[offset + 4];
        const width = (bytes[offset + 5] << 8) | bytes[offset + 6];
        return width > 0 && height > 0 ? { width, height } : null;
      }
      offset += segLen;
    }
  }
  return null;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}
function makeCanvas(width: number, height: number): AnyCanvas {
  if (typeof OffscreenCanvas !== "undefined") return new OffscreenCanvas(width, height);
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  return canvas;
}
function get2d(canvas: AnyCanvas): AnyCtx {
  const ctx = canvas.getContext("2d") as AnyCtx | null;
  if (!ctx) throw new Error("2D canvas context unavailable");
  return ctx;
}
async function canvasToPngBytes(canvas: AnyCanvas): Promise<Uint8Array> {
  let blob: Blob;
  if ("convertToBlob" in canvas && typeof canvas.convertToBlob === "function") {
    blob = await canvas.convertToBlob({ type: "image/png" });
  } else {
    blob = await new Promise<Blob>((resolve, reject) => {
      (canvas as HTMLCanvasElement).toBlob((result) => {
        if (result) resolve(result);
        else reject(new Error("PNG canvas encode failed"));
      }, "image/png");
    });
  }
  return new Uint8Array(await blob.arrayBuffer());
}
export interface OverlayResult {
  pngBase64: string;
  width: number;
  height: number;
}
export async function generateWatermarkOverlayPng(opts: {
  width: number;
  height: number;
  text: string;
}): Promise<OverlayResult> {
  const { width, height } = opts;
  const text = opts.text.trim();
  assertSafeDimensions(width, height, "invalid watermark canvas size");
  if (!text) throw new Error("watermark text required");
  const canvas = makeCanvas(width, height);
  const ctx = get2d(canvas);
  ctx.clearRect(0, 0, width, height);
  const fontPx = Math.max(14, Math.min(52, Math.round(height / 18)));
  ctx.font = `600 ${fontPx}px "Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", "Noto Sans SC", sans-serif`;
  ctx.fillStyle = "rgba(24, 24, 24, 0.38)";
  ctx.textAlign = "left";
  ctx.textBaseline = "middle";
  const stepX = Math.max(fontPx * 4, ctx.measureText(text).width) + 64;
  const stepY = Math.max(fontPx * 3, 72);
  const diag = Math.hypot(width, height);
  ctx.translate(width / 2, height / 2);
  ctx.rotate(-Math.PI / 6);
  let row = 0;
  for (let y = -diag; y <= diag; y += stepY, row++) {
    const offset = row % 2 === 0 ? 0 : stepX / 2;
    for (let x = -diag - offset; x <= diag; x += stepX) ctx.fillText(text, x, y);
  }
  return { pngBase64: bytesToBase64(await canvasToPngBytes(canvas)), width, height };
}
export interface NormalizedImageResult {
  pngBase64: string;
  width: number;
  height: number;
  bytes: Uint8Array;
}
export async function normalizeImageToPng(file: Blob): Promise<NormalizedImageResult> {
  // AUD-V26-35: inspect header bytes BEFORE createImageBitmap to block pixel bombs early
  const probeBuf = new Uint8Array(await file.slice(0, 65_536).arrayBuffer());
  const headerDims = readImageHeaderDimensions(probeBuf);
  if (headerDims) {
    assertSafeDimensions(headerDims.width, headerDims.height, "image dimensions exceed limit");
  }
  const bitmap = await createImageBitmap(file);
  try {
    const { width, height } = bitmap;
    assertSafeDimensions(width, height, "image dimensions exceed limit");
    const canvas = makeCanvas(width, height);
    get2d(canvas).drawImage(bitmap, 0, 0);
    const bytes = await canvasToPngBytes(canvas);
    return { pngBase64: bytesToBase64(bytes), width, height, bytes };
  } finally {
    if (typeof bitmap.close === "function") bitmap.close();
  }
}
