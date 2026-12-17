<!-- Anchor Vault · 外部协议左栏宿主容器（解耦 IdeConsole.svelte 体积上限，承接 MCP 宿主 / 编码护盾 / 联网沙盒 / AI 模型 / 平台政策） -->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { codingShieldState } from "../../stores/codingShieldState.svelte";
  import type { AiProviderDto } from "../../ipc/aiProviderBridge";
  import McpHostPanel from "./McpHostPanel.svelte";
  import CodingShieldPanel from "./CodingShieldPanel.svelte";
  import NetSandboxPanel from "./NetSandboxPanel.svelte";
  import AiProviderPanel from "./AiProviderPanel.svelte";
  import PolicyPanel from "./PolicyPanel.svelte";

  type LeftView = "host" | "coding" | "sandbox" | "ai" | "policy";

  interface Props {
    onDefaultAiChange?: (p: AiProviderDto | null) => void;
    onStageCreated?: () => void;
  }

  let { onDefaultAiChange, onStageCreated }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  let activeView = $state<LeftView>("host");

  $effect(() => {
    if (codingShieldState.focusRequestSeq > 0) {
      activeView = "coding";
    }
  });
</script>

<div class="mcp-seg" role="tablist" aria-label={zh ? "外部协议左栏视图" : "External protocol view"}>
  <button
    type="button"
    role="tab"
    class="mcp-seg-btn"
    class:on={activeView === "host"}
    aria-selected={activeView === "host"}
    onclick={() => { activeView = "host"; }}
  >
    {zh ? "MCP 宿主" : "MCP Host"}
  </button>
  <button
    type="button"
    role="tab"
    class="mcp-seg-btn"
    class:on={activeView === "coding"}
    aria-selected={activeView === "coding"}
    onclick={() => { activeView = "coding"; }}
  >
    {zh ? "编码护盾" : "Coding Shield"}
    {#if codingShieldState.readyToApply.length > 0 || codingShieldState.approvedOrphans.length > 0}
      <span class="mcp-seg-dot" aria-hidden="true"></span>
    {/if}
  </button>
  <button
    type="button"
    role="tab"
    class="mcp-seg-btn"
    class:on={activeView === "sandbox"}
    aria-selected={activeView === "sandbox"}
    onclick={() => { activeView = "sandbox"; }}
  >
    {zh ? "联网沙盒" : "Net Sandbox"}
  </button>
  <button
    type="button"
    role="tab"
    class="mcp-seg-btn"
    class:on={activeView === "ai"}
    aria-selected={activeView === "ai"}
    onclick={() => { activeView = "ai"; }}
  >
    {zh ? "AI 模型" : "AI Models"}
  </button>
  <button
    type="button"
    role="tab"
    class="mcp-seg-btn"
    class:on={activeView === "policy"}
    aria-selected={activeView === "policy"}
    onclick={() => { activeView = "policy"; }}
  >
    {zh ? "平台政策" : "Policies"}
  </button>
</div>

{#if activeView === "host"}
  <McpHostPanel />
{:else if activeView === "coding"}
  <CodingShieldPanel {onStageCreated} />
{:else if activeView === "sandbox"}
  <NetSandboxPanel />
{:else if activeView === "policy"}
  <PolicyPanel />
{:else}
  <AiProviderPanel onDefaultChange={(p) => { onDefaultAiChange?.(p); }} />
{/if}

<style>
  .mcp-seg {
    display: inline-flex;
    flex-wrap: wrap;
    gap: 4px;
    padding: 3px;
    border-radius: 7px;
    background: var(--bg-1);
    border: 1px solid var(--l-1);
    align-self: flex-start;
  }
  .mcp-seg-btn {
    border: 0;
    background: transparent;
    color: var(--t-3);
    font-size: 11px;
    font-weight: 500;
    padding: 3px 9px;
    border-radius: 5px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .mcp-seg-btn:hover {
    color: var(--t-1);
    background: var(--hov);
  }
  .mcp-seg-btn.on {
    background: var(--bg-3);
    color: var(--gold);
    font-weight: 600;
  }
  .mcp-seg-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--gold);
    flex-shrink: 0;
  }
</style>
