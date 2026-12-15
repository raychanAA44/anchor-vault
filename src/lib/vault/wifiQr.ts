/**
 * Anchor Vault v0.9 · 纯本地离线 ISO/IEC 18004 标准 QR Code 生成器（V2–V15）
 *
 * - 100% 本地纯 TypeScript 实现标准 QR Code（Byte 模式，ECC Level L，Version 2–15，支持最长 520 字节载荷）
 * - 完整支持多对齐图案、V7+ BCH(18,6) 版本信息、V10+ 16-bit 字节计数、双组 RS 块交错与 ISO 4 模块静区
 * - 严禁任何外链图片 URL 或网络请求
 */

import { buildWifiQrPayload } from "../registry/categoryTaxonomy";
import type { EssentialCredential } from "../types";

// GF(256) with primitive polynomial 0x11d
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly: Uint8Array = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEcc(data: Uint8Array, eccLen: number): Uint8Array {
  const gen = rsGeneratorPoly(eccLen);
  const res = new Uint8Array(eccLen);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ res[0];
    res.copyWithin(0, 1);
    res[eccLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < eccLen; j += 1) {
        res[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return res;
}

interface QrVersionSpec {
  version: number;
  size: number;
  dataCodewords: number;
  eccPerBlock: number;
  g1Blocks: number;
  g1DataLen: number;
  g2Blocks: number;
  g2DataLen: number;
  alignment: number[];
}

// ISO/IEC 18004 Table 9 & Annex E — ECC Level L specs for Versions 2..15 (max 520 bytes in V15)
const QR_SPECS: readonly QrVersionSpec[] = [
  { version: 2, size: 25, dataCodewords: 34, eccPerBlock: 10, g1Blocks: 1, g1DataLen: 34, g2Blocks: 0, g2DataLen: 0, alignment: [6, 18] },
  { version: 3, size: 29, dataCodewords: 55, eccPerBlock: 15, g1Blocks: 1, g1DataLen: 55, g2Blocks: 0, g2DataLen: 0, alignment: [6, 22] },
  { version: 4, size: 33, dataCodewords: 80, eccPerBlock: 20, g1Blocks: 1, g1DataLen: 80, g2Blocks: 0, g2DataLen: 0, alignment: [6, 26] },
  { version: 5, size: 37, dataCodewords: 108, eccPerBlock: 26, g1Blocks: 1, g1DataLen: 108, g2Blocks: 0, g2DataLen: 0, alignment: [6, 30] },
  { version: 6, size: 41, dataCodewords: 136, eccPerBlock: 18, g1Blocks: 2, g1DataLen: 68, g2Blocks: 0, g2DataLen: 0, alignment: [6, 34] },
  { version: 7, size: 45, dataCodewords: 156, eccPerBlock: 20, g1Blocks: 2, g1DataLen: 78, g2Blocks: 0, g2DataLen: 0, alignment: [6, 22, 38] },
  { version: 8, size: 49, dataCodewords: 194, eccPerBlock: 24, g1Blocks: 2, g1DataLen: 97, g2Blocks: 0, g2DataLen: 0, alignment: [6, 24, 42] },
  { version: 9, size: 53, dataCodewords: 232, eccPerBlock: 30, g1Blocks: 2, g1DataLen: 116, g2Blocks: 0, g2DataLen: 0, alignment: [6, 26, 46] },
  { version: 10, size: 57, dataCodewords: 274, eccPerBlock: 18, g1Blocks: 2, g1DataLen: 68, g2Blocks: 2, g2DataLen: 69, alignment: [6, 28, 50] },
  { version: 11, size: 61, dataCodewords: 324, eccPerBlock: 20, g1Blocks: 4, g1DataLen: 81, g2Blocks: 0, g2DataLen: 0, alignment: [6, 30, 54] },
  { version: 12, size: 65, dataCodewords: 370, eccPerBlock: 24, g1Blocks: 2, g1DataLen: 92, g2Blocks: 2, g2DataLen: 93, alignment: [6, 32, 58] },
  { version: 13, size: 69, dataCodewords: 428, eccPerBlock: 26, g1Blocks: 4, g1DataLen: 107, g2Blocks: 0, g2DataLen: 0, alignment: [6, 34, 62] },
  { version: 14, size: 73, dataCodewords: 461, eccPerBlock: 30, g1Blocks: 3, g1DataLen: 115, g2Blocks: 1, g2DataLen: 116, alignment: [6, 26, 46, 66] },
  { version: 15, size: 77, dataCodewords: 523, eccPerBlock: 22, g1Blocks: 5, g1DataLen: 87, g2Blocks: 1, g2DataLen: 88, alignment: [6, 26, 48, 70] },
];

// Format info bits for ECC Level L (01) + Mask 0 (000) -> 01000 with BCH(15,5) + XOR 101010000010010 = 0x77c4
const FORMAT_L_MASK0 = 0x77c4;
export const QR_QUIET_ZONE = 4;

/** BCH(18, 6) version information bits for Version >= 7 (generator polynomial 0x1f25). */
function computeVersionInfoBits(version: number): number {
  let rem = version << 12;
  for (let i = 17; i >= 12; i -= 1) {
    if ((rem >> i) & 1) {
      rem ^= 0x1f25 << (i - 12);
    }
  }
  return (version << 12) | rem;
}

function utf8Bytes(text: string): Uint8Array {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(text);
  }
  const arr: number[] = [];
  for (let i = 0; i < text.length; i += 1) {
    arr.push(text.charCodeAt(i) & 0xff);
  }
  return new Uint8Array(arr);
}

function escapeXmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

/** 底层 ISO/IEC 18004 QR 矩阵编码器（V2–V15，ECC Level L，Byte 模式，Mask 0）。 */
export function encodeQrMatrix(payload: string): {
  version: number;
  size: number;
  modules: Uint8Array;
  truncated: boolean;
} {
  const bytes = utf8Bytes(payload);
  const spec =
    QR_SPECS.find((s) => bytes.length + (s.version <= 9 ? 2 : 3) <= s.dataCodewords) ??
    QR_SPECS[QR_SPECS.length - 1];
  const headerBytes = spec.version <= 9 ? 2 : 3;
  const maxBytes = spec.dataCodewords - headerBytes;
  const truncated = bytes.length > maxBytes;
  const trimmed = truncated ? bytes.slice(0, maxBytes) : bytes;

  // Build bit buffer: Mode 0100 (Byte), 8-bit (V<=9) or 16-bit (V>=10) length, payload bytes, terminator, pad bytes
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i -= 1) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(trimmed.length, spec.version <= 9 ? 8 : 16);
  for (const b of trimmed) pushBits(b, 8);

  const totalDataBits = spec.dataCodewords * 8;
  for (let i = 0; i < 4 && bits.length < totalDataBits; i += 1) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCw = new Uint8Array(spec.dataCodewords);
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let b = 0; b < 8; b += 1) v = (v << 1) | (bits[i + b] ?? 0);
    dataCw[i / 8] = v;
  }
  let padIdx = bits.length / 8;
  let toggle = true;
  while (padIdx < spec.dataCodewords) {
    dataCw[padIdx] = toggle ? 0xec : 0x11;
    toggle = !toggle;
    padIdx += 1;
  }

  // Split Group 1 & Group 2 blocks & compute RS ECC
  const dataBlocks: Uint8Array[] = [];
  const eccBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let b = 0; b < spec.g1Blocks; b += 1) {
    const slice = dataCw.slice(offset, offset + spec.g1DataLen);
    offset += spec.g1DataLen;
    dataBlocks.push(slice);
    eccBlocks.push(rsComputeEcc(slice, spec.eccPerBlock));
  }
  for (let b = 0; b < spec.g2Blocks; b += 1) {
    const slice = dataCw.slice(offset, offset + spec.g2DataLen);
    offset += spec.g2DataLen;
    dataBlocks.push(slice);
    eccBlocks.push(rsComputeEcc(slice, spec.eccPerBlock));
  }

  // Interleave data codewords across Group 1 + Group 2, then interleave ECC codewords
  const finalCodewords: number[] = [];
  const maxBlockDataLen = spec.g2Blocks > 0 ? spec.g2DataLen : spec.g1DataLen;
  for (let i = 0; i < maxBlockDataLen; i += 1) {
    for (let b = 0; b < dataBlocks.length; b += 1) {
      if (i < dataBlocks[b].length) {
        finalCodewords.push(dataBlocks[b][i]);
      }
    }
  }
  for (let i = 0; i < spec.eccPerBlock; i += 1) {
    for (let b = 0; b < eccBlocks.length; b += 1) {
      finalCodewords.push(eccBlocks[b][i]);
    }
  }

  const size = spec.size;
  const modules = new Uint8Array(size * size);
  const isFunc = new Uint8Array(size * size);

  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    modules[r * size + c] = dark ? 1 : 0;
    isFunc[r * size + c] = 1;
  };

  // Finder patterns + separators
  const drawFinder = (r0: number, c0: number) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(r, c, inOuter && (onBorder || inCenter));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Multi-alignment patterns (Cartesian product of alignment coords, skipping the 3 Finder corners)
  const alignCount = spec.alignment.length;
  for (let i = 0; i < alignCount; i += 1) {
    for (let j = 0; j < alignCount; j += 1) {
      if (
        (i === 0 && j === 0) ||
        (i === 0 && j === alignCount - 1) ||
        (i === alignCount - 1 && j === 0)
      ) {
        continue;
      }
      const ar = spec.alignment[i];
      const ac = spec.alignment[j];
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFunc(ar + dr, ac + dc, dark);
        }
      }
    }
  }

  // Dark module
  setFunc(size - 8, 8, true);

  // Format information (L + Mask 0)
  for (let i = 0; i <= 5; i += 1) setFunc(8, i, ((FORMAT_L_MASK0 >> (14 - i)) & 1) === 1);
  setFunc(8, 7, ((FORMAT_L_MASK0 >> 8) & 1) === 1);
  setFunc(8, 8, ((FORMAT_L_MASK0 >> 7) & 1) === 1);
  setFunc(7, 8, ((FORMAT_L_MASK0 >> 6) & 1) === 1);
  for (let i = 9; i < 15; i += 1) setFunc(14 - i, 8, ((FORMAT_L_MASK0 >> (14 - i)) & 1) === 1);

  for (let i = 0; i < 8; i += 1) setFunc(8, size - 1 - i, ((FORMAT_L_MASK0 >> i) & 1) === 1);
  for (let i = 8; i < 15; i += 1) setFunc(size - 15 + i, 8, ((FORMAT_L_MASK0 >> i) & 1) === 1);

  // Version information bits for Version >= 7
  if (spec.version >= 7) {
    const versionBits = computeVersionInfoBits(spec.version);
    for (let i = 0; i < 18; i += 1) {
      const dark = ((versionBits >> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, dark); // top-right (r=0..5, c=size-11..size-9)
      setFunc(b, a, dark); // bottom-left (r=size-11..size-9, c=0..5)
    }
  }

  // Place data bits (zigzag) with Mask 0: (r + c) % 2 === 0
  let bitIdx = 0;
  const totalBits = finalCodewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((size - 1 - right) >> 1) % 2 === 0;
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step;
      for (let j = 0; j < 2; j += 1) {
        const c = right - j;
        if (isFunc[r * size + c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (finalCodewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
        }
        bitIdx += 1;
        if ((r + c) % 2 === 0) bit ^= 1;
        modules[r * size + c] = bit;
      }
    }
  }

  return { version: spec.version, size, modules, truncated };
}

/** 将 QR 模块矩阵拼装为单条 SVG `<path d="...">`（供原生 Svelte `<svg>` 零 `{@html}` 渲染）。 */
export function buildQrSvgPath(size: number, modules: Uint8Array, quiet = QR_QUIET_ZONE): string {
  const rects: string[] = [];
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r * size + c] === 1) {
        rects.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      }
    }
  }
  return rects.join("");
}

/** 生成通用纯本地离线 ISO/IEC 18004 QR SVG（V2–V15，quiet zone = 4，0 外链）。 */
export function generateQrSvg(
  payload: string,
  pixelSize = 160,
  ariaLabel = "QR Code",
): {
  payload: string;
  version: number;
  svg: string;
  moduleCount: number;
  truncated: boolean;
  viewBoxSize: number;
  pathD: string;
} {
  const { version, size, modules, truncated } = encodeQrMatrix(payload);
  const viewBoxSize = size + QR_QUIET_ZONE * 2;
  const pathD = buildQrSvgPath(size, modules, QR_QUIET_ZONE);
  const safeLabel = escapeXmlAttr(ariaLabel);

  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" width="${pixelSize}" height="${pixelSize}" viewBox="0 0 ${viewBoxSize} ${viewBoxSize}" shape-rendering="crispEdges" role="img" aria-label="${safeLabel}">` +
    `<rect width="${viewBoxSize}" height="${viewBoxSize}" fill="#FFFFFF"/>` +
    `<path d="${pathD}" fill="#141210"/>` +
    `</svg>`;

  return {
    payload,
    version,
    svg,
    moduleCount: size,
    truncated,
    viewBoxSize,
    pathD,
  };
}

/** 生成纯本地离线标准 Wi-Fi QR 内联 SVG 字符串（0 外链，保留既有签名零回归） */
export function generateWifiQrSvg(
  cred: EssentialCredential,
  pixelSize = 156,
): { payload: string; svg: string; moduleCount: number } {
  const payload = buildWifiQrPayload(cred);
  const { svg, moduleCount } = generateQrSvg(payload, pixelSize, "Wi-Fi QR");
  return { payload, svg, moduleCount };
}
