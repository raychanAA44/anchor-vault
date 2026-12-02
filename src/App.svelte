<!-- Anchor Vault v4.4 · 单画布主壳
     S0：四段骨架 / 双主题 / 防窥遮蔽 / ⌘J IDE 控制台外壳 / 中英切换
     S6：全局快捷键 / ⌘K 本地秒搜 / 按键图谱 / 冷启动与空状态 / 错误通知条 / 锁屏
     Zero-Sidebar：所有导航均为顶栏内五主视图，无前端 Router。
-->
<script lang="ts">
  import { onMount } from "svelte";

  // ---- 视图组件 ----
  import TopBar       from "./lib/components/TopBar.svelte";
  import BottomBar    from "./lib/components/BottomBar.svelte";
  import IdeConsole   from "./lib/components/IdeConsole.svelte";
  import ViewOverview from "./lib/components/ViewOverview.svelte";
  import ViewVault    from "./lib/components/ViewVault.svelte";
  import ViewRegister from "./lib/components/ViewRegister.svelte";
  import ViewGraph    from "./lib/components/ViewGraph.svelte";
  import Toast        from "./lib/components/Toast.svelte";
  import EmptyState   from "./lib/components/EmptyState.svelte";

  // ---- S6 浮层 ----
  import NoticeBar       from "./lib/components/NoticeBar.svelte";
  import KeymapOverlay   from "./lib/components/KeymapOverlay.svelte";
  import CommandPalette  from "./lib/components/CommandPalette.svelte";
  import SettingsPanel   from "./lib/components/SettingsPanel.svelte";
  import ColdStart       from "./lib/components/ColdStart.svelte";
  import LockScreen      from "./lib/components/LockScreen.svelte";

  // ---- 全局共享状态（Svelte 5 Runes） ----
  import { appState, clearNotice, showNotice, showToast } from "./lib/stores/appState.svelte";
  import { t } from "./lib/i18n";
  import {
    bootstrap,
    hasTauriRuntime,
    listMailMessages,
    revealSecret,
  } from "./lib/stores/vaultStore.svelte";

  let isMac = false;
  onMount(() => {
    isMac = /Mac|iPhone|iPad|iPod/.test(navigator.platform || navigator.userAgent);
    // P1A-FE-WIRE：桌面端真实 bootstrap，失败经 Notice 呈现，绝不回退假数据。
    if (hasTauriRuntime()) {
      bootstrap().catch((raw) => {
        const msg = raw && typeof raw === "object" && "message" in raw
          ? String((raw as { message: unknown }).message)
          : String(raw ?? "");
        showNotice({
          tone: "error",
          title: appState.lang === "zh" ? "保险库加载失败" : "Vault load failed",
          message: msg,
          retry: true,
        });
      });
    }
  });

  // 视图切换时滚动到顶部（无动画——避免 layout shift）
  $effect(() => {
    const _page = appState.page;
    const stage = document.getElementById("main-stage");
    if (stage) stage.scrollTop = 0;
  });

  // 双主题与防窥状态唯一同步点（设置抽屉 / 冷启动 / 快捷键都走这里）
  $effect(() => {
    document.documentElement.setAttribute("data-theme", appState.theme);
    document.body.classList.toggle("masked", appState.mask);
  });

  function editable(target: EventTarget | null): boolean {
    const el = target as HTMLElement | null;
    if (!el) return false;
    return el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable;
  }

  function isMaskCombo(e: KeyboardEvent): boolean {
    const mod = e.metaKey || e.ctrlKey;
    return isMac ? mod && e.key === "." : mod && e.altKey && e.key.toLowerCase() === "l";
  }

  function closeTopmost(): boolean {
    if (appState.locked) return true;            // 锁定态不可用 Esc 绕过
    if (appState.coldStartOpen) { appState.coldStartOpen = false; return true; }
    if (appState.paletteOpen) { appState.paletteOpen = false; return true; }
    if (appState.keymapOpen) { appState.keymapOpen = false; return true; }
    if (appState.settingsOpen) { appState.settingsOpen = false; return true; }
    if (appState.notice) { clearNotice(); return true; }
    return false;
  }

  /** 读取真实活跃验证码：最新未过期 verification_code_ref，经 revealSecret 解封。无命中返回 null。 */
  async function readActiveOtp(): Promise<{ code: string; from: string } | null> {
    if (!hasTauriRuntime()) return null;
    try {
      const page = await listMailMessages({});
      const now = Date.now();
      const items = (page.items ?? []).filter((m) => m.verification_code_ref);
      // 最新优先：received_at 倒序
      items.sort((a, b) => (b.received_at ?? 0) - (a.received_at ?? 0));
      for (const m of items) {
        if (m.verification_expires_at && m.verification_expires_at <= now) continue;
        const ref = m.verification_code_ref;
        if (!ref) continue;
        try {
          const plain = await revealSecret({ cold_blob_id: ref.cold_blob_id });
          const code = plain.plaintext?.trim();
          if (!code) continue;
          const from = m.from && typeof m.from === "object"
            ? String((m.from as { address?: unknown }).address ?? "")
            : "";
          return { code, from };
        } catch {
          continue;
        }
      }
      return null;
    } catch {
      return null;
    }
  }

  function handleKeydown(e: KeyboardEvent) {
    const mod = e.metaKey || e.ctrlKey;
    const inField = editable(e.target);

    // Esc 统一退栈
    if (e.key === "Escape") {
      if (closeTopmost()) { e.preventDefault(); return; }
      if (!inField) { appState.consoleOpen = false; return; }
    }

    if (appState.locked || appState.coldStartOpen) return;

    // ⌘/Ctrl + K · 本地秒搜
    if (mod && !e.shiftKey && e.key.toLowerCase() === "k") {
      e.preventDefault();
      appState.paletteOpen = !appState.paletteOpen;
      appState.keymapOpen = false;
      return;
    }

    // ⌘/Ctrl + J · 底部控制台
    if (mod && !e.shiftKey && e.key.toLowerCase() === "j") {
      e.preventDefault();
      appState.consoleOpen = !appState.consoleOpen;
      return;
    }

    // ⌘/Ctrl + / · 按键图谱
    if (mod && e.key === "/") {
      e.preventDefault();
      appState.keymapOpen = !appState.keymapOpen;
      appState.paletteOpen = false;
      return;
    }

    // ⌘/Ctrl + L · 立即锁定（Windows 的 Ctrl+Alt+L 留给隐私遮蔽）
    if (mod && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "l") {
      e.preventDefault();
      appState.locked = true;
      showToast(t("lock_locked_toast"));
      return;
    }

    // ⌘/Ctrl + 1…4 · 主视图；⌘/Ctrl + Shift + 1…3 · 控制台标签
    if (mod && /^Digit[1-4]$/.test(e.code)) {
      const n = Number(e.code.slice(-1));
      e.preventDefault();
      if (e.shiftKey) {
        if (n <= 3) {
          appState.consoleTab = (["cmd", "tools", "mcp"] as const)[n - 1];
          appState.consoleOpen = true;
        }
      } else {
        appState.page = (["overview", "vault", "register", "graph"] as const)[n - 1];
      }
      return;
    }

    // 隐私遮蔽
    if (isMaskCombo(e)) {
      e.preventDefault();
      appState.mask = !appState.mask;
      return;
    }

    // ⌘/Ctrl + Shift + C · 复制最新验证码（注册台真实 OTP，无则轻提示）
    if (mod && e.shiftKey && e.key.toLowerCase() === "c" && !inField) {
      e.preventDefault();
      if (appState.page === "register") {
        void readActiveOtp().then((otp) => {
          if (otp && !appState.mask) {
            navigator.clipboard?.writeText(otp.code).catch(() => {});
            showToast(t("copied"));
          } else {
            showToast(appState.lang === "zh" ? "无可用验证码" : "No verification code available");
          }
        });
      }
      return;
    }

    // ⌘/Ctrl + Z · 撤销指令台注入（输入框内保留原生文本撤销）
    if (mod && !e.shiftKey && e.key.toLowerCase() === "z" && !inField) {
      e.preventDefault();
      appState.consoleUndoSeq++;
      return;
    }
  }
</script>

<svelte:window on:keydown={handleKeydown} />

<!-- 四段骨架: 44px / 1fr / auto / 28px -->
<div
  id="app"
  data-theme={appState.theme}
  class:masked={appState.mask}
>
  <!-- 进度脉冲条 -->
  <div id="pulse-line"></div>

  <!-- 顶栏 44px -->
  <TopBar />
  <NoticeBar />

  <!-- 主舞台 1fr -->
  <main id="main-stage">
    {#if appState.demoEmpty}
      <EmptyState view={appState.page} />
    {:else if appState.page === "overview"}
      <ViewOverview />
    {:else if appState.page === "vault"}
      <ViewVault />
    {:else if appState.page === "register"}
      <ViewRegister />
    {:else if appState.page === "graph"}
      <ViewGraph />
    {:else}
      <div class="stage-fallback f-mono">
        {appState.page}
      </div>
    {/if}
  </main>

  <!-- 底部 IDE 控制台 auto（高度由 IdeConsole 自身管理） -->
  <IdeConsole />

  <!-- 底栏 28px -->
  <BottomBar />

  <Toast />

  <!-- S6 浮层 -->
  <SettingsPanel />
  <CommandPalette />
  <KeymapOverlay />
  <ColdStart />
  <LockScreen />
</div>

<style>
  /* App.svelte 只负责宿主容器不含任何 token 定义 */
  :global(html[data-theme="dark"])  { color-scheme: dark; }
  :global(html[data-theme="light"]) { color-scheme: light; }

  .stage-fallback {
    display: flex; align-items: center; justify-content: center;
    height: 100%; color: var(--t-4); font-size: 12px;
  }
</style>
