/**
 * Anchor Vault v0.8 · R6.2 纯本地离线 Wi-Fi 标准 QR SVG 生成器
 *
 * - 100% 本地纯 TypeScript 实现标准 QR Code（Byte 模式，ECC Level L，Version 2–6，支持最长 134 字节 Wi-Fi 载荷）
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
  blocks: number;
  alignment: number[];
}

// Level L specs for Versions 2..6 (single-block for V2..V5, 2-block for V6)
const QR_SPECS: readonly QrVersionSpec[] = [
  { version: 2, size: 25, dataCodewords: 34, eccPerBlock: 10, blocks: 1, alignment: [6, 18] },
  { version: 3, size: 29, dataCodewords: 55, eccPerBlock: 15, blocks: 1, alignment: [6, 22] },
  { version: 4, size: 33, dataCodewords: 80, eccPerBlock: 20, blocks: 1, alignment: [6, 26] },
  { version: 5, size: 37, dataCodewords: 108, eccPerBlock: 26, blocks: 1, alignment: [6, 30] },
  { version: 6, size: 41, dataCodewords: 136, eccPerBlock: 18, blocks: 2, alignment: [6, 34] },
];

// Format info bits for ECC Level L (01) + Mask 0 (000) -> 01000 with BCH(15,5) + XOR 101010000010010 = 0x77c4
const FORMAT_L_MASK0 = 0x77c4;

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

function encodeQrMatrix(payload: string): { size: number; modules: Uint8Array } {
  const bytes = utf8Bytes(payload);
  const spec =
    QR_SPECS.find((s) => bytes.length + 2 <= s.dataCodewords) ?? QR_SPECS[QR_SPECS.length - 1];
  const maxBytes = spec.dataCodewords - 2;
  const trimmed = bytes.length > maxBytes ? bytes.slice(0, maxBytes) : bytes;

  // Build bit buffer: Mode 0100 (Byte), 8-bit length, payload bytes, terminator, pad bytes
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i -= 1) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(trimmed.length, 8);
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

  // Split blocks & compute RS ECC
  const blockDataLen = Math.floor(spec.dataCodewords / spec.blocks);
  const dataBlocks: Uint8Array[] = [];
  const eccBlocks: Uint8Array[] = [];
  for (let b = 0; b < spec.blocks; b += 1) {
    const slice = dataCw.slice(b * blockDataLen, (b + 1) * blockDataLen);
    dataBlocks.push(slice);
    eccBlocks.push(rsComputeEcc(slice, spec.eccPerBlock));
  }

  const finalCodewords: number[] = [];
  for (let i = 0; i < blockDataLen; i += 1) {
    for (let b = 0; b < spec.blocks; b += 1) finalCodewords.push(dataBlocks[b][i]);
  }
  for (let i = 0; i < spec.eccPerBlock; i += 1) {
    for (let b = 0; b < spec.blocks; b += 1) finalCodewords.push(eccBlocks[b][i]);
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

  // Alignment pattern (bottom-right intersection)
  const alignPos = spec.alignment[spec.alignment.length - 1];
  for (let dr = -2; dr <= 2; dr += 1) {
    for (let dc = -2; dc <= 2; dc += 1) {
      const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
      setFunc(alignPos + dr, alignPos + dc, dark);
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

  return { size, modules };
}

/** 生成纯本地离线标准 Wi-Fi QR 内联 SVG 字符串（0 外链） */
export function generateWifiQrSvg(
  cred: EssentialCredential,
  pixelSize = 156,
): { payload: string; svg: string; moduleCount: number } {
  const payload = buildWifiQrPayload(cred);
  const { size, modules } = encodeQrMatrix(payload);
  const quiet = 2;
  const vb = size + quiet * 2;

  const rects: string[] = [];
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r * size + c] === 1) {
        rects.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      }
    }
  }

  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" width="${pixelSize}" height="${pixelSize}" viewBox="0 0 ${vb} ${vb}" shape-rendering="crispEdges" role="img" aria-label="Wi-Fi QR">` +
    `<rect width="${vb}" height="${vb}" fill="#FFFFFF"/>` +
    `<path d="${rects.join("")}" fill="#141210"/>` +
    `</svg>`;

  return { payload, svg, moduleCount: size };
}
