/**
 * Anchor Vault v4.4 · 运行时平台键帽显示（CH-13）
 * 仅用于 UI 文案，不参与快捷键判定；快捷键同时接受 meta 与 ctrl。
 */
export const isMac =
  typeof navigator !== "undefined" &&
  /Mac|iPhone|iPad|iPod/.test(navigator.platform || navigator.userAgent);

export const modKey = isMac ? "⌘" : "Ctrl";

export function modCombo(key: string): string {
  return isMac ? `⌘${key}` : `Ctrl+${key}`;
}
