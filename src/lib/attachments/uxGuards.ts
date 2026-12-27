/**
 * Anchor Vault · Svelte 5 {@attach} 零依赖 UX 微守卫
 *
 * 统一判定中文输入法组合态（IME composing），避免选字回车误触发提交/执行。
 */

import type { Attachment } from "svelte/attachments";

export function isImeComposing(e: KeyboardEvent): boolean {
  return Boolean(e.isComposing || e.keyCode === 229);
}

/**
 * Svelte 5 Attachment：仅在非 IME 组合态按下 Enter 时调用 `handler`。
 */
export function imeSafeEnter(handler: (e: KeyboardEvent) => void): Attachment<HTMLElement> {
  return (node) => {
    const onKeydown = (e: KeyboardEvent) => {
      if (e.key !== "Enter" || isImeComposing(e)) return;
      handler(e);
    };
    node.addEventListener("keydown", onKeydown);
    return () => node.removeEventListener("keydown", onKeydown);
  };
}
