function nextInt(max: number): number {
  if (max <= 0) return 0;
  try {
    const g = globalThis as unknown as { crypto?: { getRandomValues?: (a: Uint32Array) => void } };
    const fn = g.crypto?.getRandomValues;
    if (typeof fn === "function") {
      const buf = new Uint32Array(1);
      fn.call(g.crypto, buf);
      return Number(buf[0] % max);
    }
  } catch {
    /* fall through to Math.random */
  }
  return Math.floor(Math.random() * max);
}

function cleanTag(platform: string): string {
  const ascii = (platform ?? "").replace(/[^A-Za-z0-9]/g, "");
  if (ascii.length >= 4) return ascii.slice(0, 4);
  if (ascii.length > 0) return ascii.padEnd(4, "x");
  return "Plat";
}

export function randomDigits(n: number): string {
  let out = "";
  for (let i = 0; i < n; i += 1) out += String(nextInt(10));
  return out;
}

export function generateHabitPassword(platform: string): string {
  const tag = cleanTag(platform);
  return `Anchor_${tag}#2026-${randomDigits(4)}`;
}

const PHRASE_A = ["Cedar", "Harbor", "Maple", "Willow", "Juniper", "Alder"];
const PHRASE_B = ["Harbor", "Meadow", "Summit", "Grove", "Beacon", "Field"];

export function generatePhrasePassword(): string {
  const a = PHRASE_A[nextInt(PHRASE_A.length)] ?? "Cedar";
  const b = PHRASE_B[nextInt(PHRASE_B.length)] ?? "Harbor";
  return `${a}-${b.slice(0, 5)}${randomDigits(2)}`;
}

const RANDOM_SET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%&*";

export function generateRandomPassword(len = 16): string {
  const n = len >= 12 && len <= 64 ? len : 16;
  let out = "";
  for (let i = 0; i < n; i += 1) out += RANDOM_SET[nextInt(RANDOM_SET.length)] ?? "x";
  return out;
}

export function digitsOnly(input: string): string {
  return (input ?? "").replace(/[^0-9]/g, "");
}

export function maskMiddle(value: string, head = 2, tail = 2): string {
  const v = value ?? "";
  if (!v) return "—";
  if (v.length <= head + tail) return "••••••";
  return `${v.slice(0, head)}••••${v.slice(-tail)}`;
}
