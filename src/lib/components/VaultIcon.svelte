<!-- Anchor Vault v0.7 · Phase 0 · Unified 1.5px SVG icon set
     34 minimalist geometric glyphs, stroke="currentColor", zero Emoji.
-->
<script module lang="ts">
  export type VaultIconName =
    | "platform_account"
    | "cloud_account"
    | "email"
    | "card"
    | "identity"
    | "address"
    | "phone"
    | "proxy_node"
    | "ssh_key"
    | "browser_container"
    | "eye"
    | "eye_off"
    | "copy"
    | "edit"
    | "lock"
    | "unlock"
    | "refresh"
    | "menu"
    | "more"
    | "warn"
    | "check"
    | "close"
    | "shield"
    | "trash"
    | "history"
    | "chevron_down"
    | "search"
    | "sun"
    | "moon"
    | "globe"
    | "terminal"
    | "plus"
    | "key"
    | "vault";
</script>

<script lang="ts">
  let {
    name,
    size = 14,
    strokeWidth = 1.5,
    class: className = "",
  }: {
    name: VaultIconName;
    size?: number;
    strokeWidth?: number;
    class?: string;
  } = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width={strokeWidth}
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
  class="vault-ico {className}"
>
  {#if name === "platform_account"}
    <circle cx="12" cy="8" r="3.2" />
    <path d="M5.5 19c1.2-3.2 3.8-5 6.5-5s5.3 1.8 6.5 5" />
  {:else if name === "cloud_account"}
    <path d="M7 18a4 4 0 0 1 .5-7.97A5.5 5.5 0 0 1 18.2 12 3.5 3.5 0 0 1 17.5 18Z" />
    <circle cx="12" cy="13.4" r="1.4" />
  {:else if name === "email"}
    <rect x="4" y="6" width="16" height="12" rx="1.5" />
    <path d="M4.5 7.5 12 13l7.5-5.5" />
  {:else if name === "card"}
    <rect x="3.5" y="6" width="17" height="12" rx="1.5" />
    <path d="M3.5 10h17" />
    <path d="M6.5 14.5h4" />
  {:else if name === "identity"}
    <rect x="5" y="4.5" width="14" height="15" rx="1.5" />
    <circle cx="12" cy="10.5" r="2" />
    <path d="M8.5 16c.8-2 2-2.8 3.5-2.8s2.7.8 3.5 2.8" />
  {:else if name === "address"}
    <path d="M12 21s-6-5.3-6-10a6 6 0 0 1 12 0c0 4.7-6 10-6 10Z" />
    <circle cx="12" cy="11" r="2" />
  {:else if name === "phone"}
    <rect x="7.5" y="3.5" width="9" height="17" rx="1.5" />
    <path d="M11 17.8h2" />
  {:else if name === "proxy_node"}
    <circle cx="6" cy="6" r="2" />
    <circle cx="18" cy="6" r="2" />
    <circle cx="12" cy="18" r="2" />
    <path d="M7.5 7.5 10.5 16M16.5 7.5 13.5 16M8 6h8" />
  {:else if name === "ssh_key"}
    <circle cx="8" cy="8" r="3.2" />
    <path d="M10.2 10.2 19 19M16 16l2.5-2.5M13.5 13.5 16 11" />
  {:else if name === "browser_container"}
    <rect x="4" y="5" width="16" height="14" rx="1.5" />
    <path d="M4 9h16" />
    <path d="M6.4 7h.4M8.9 7h.4" />
  {:else if name === "eye"}
    <path d="M3.5 12S6 6.5 12 6.5 20.5 12 20.5 12 18 17.5 12 17.5 3.5 12 3.5 12Z" />
    <circle cx="12" cy="12" r="2.4" />
  {:else if name === "eye_off"}
    <path d="M4 4l16 16" />
    <path d="M9.9 7.2A8.6 8.6 0 0 1 12 7c4.5 0 7.3 3.3 8.5 5-.5.9-1.6 2.4-3.3 3.5M6 8.5C4.7 9.7 3.9 11 3.5 12c1.2 1.7 4 5 8.5 5 1 0 2-.2 2.8-.5" />
  {:else if name === "copy"}
    <rect x="9" y="9" width="11" height="11" rx="1.5" />
    <path d="M5.5 15h-1A1 1 0 0 1 3.5 14V4.5A1 1 0 0 1 4.5 3.5H14A1 1 0 0 1 15 4.5v1" />
  {:else if name === "edit"}
    <path d="M4 20l1-4L16.5 4.5a1.4 1.4 0 0 1 2 2L7 18l-3 2Z" />
    <path d="M14.5 6.5l2 2" />
  {:else if name === "lock"}
    <rect x="5" y="10.5" width="14" height="9.5" rx="1.5" />
    <path d="M8 10.5V8a4 4 0 0 1 8 0v2.5" />
  {:else if name === "unlock"}
    <rect x="5" y="10.5" width="14" height="9.5" rx="1.5" />
    <path d="M8 10.5V8a4 4 0 0 1 7.8-1.2" />
  {:else if name === "refresh"}
    <path d="M19.5 12a7.5 7.5 0 1 1-2.2-5.3" />
    <path d="M19.5 3.5v4h-4" />
  {:else if name === "menu"}
    <path d="M4 7h16M4 12h16M4 17h16" />
  {:else if name === "more"}
    <circle cx="5.5" cy="12" r="1" />
    <circle cx="12" cy="12" r="1" />
    <circle cx="18.5" cy="12" r="1" />
  {:else if name === "warn"}
    <path d="M12 4 2.8 19.5h18.4L12 4Z" />
    <path d="M12 10v4.2" />
    <path d="M12 16.8v.4" />
  {:else if name === "check"}
    <path d="M4.5 12.5 10 18 19.5 6.5" />
  {:else if name === "close"}
    <path d="M6 6l12 12M18 6 6 18" />
  {:else if name === "shield"}
    <path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3Z" />
  {:else if name === "trash"}
    <path d="M4.5 6.5h15M9.5 6V4.5A1 1 0 0 1 10.5 3.5h3a1 1 0 0 1 1 1V6" />
    <path d="M6.5 6.5 7.4 20a1 1 0 0 0 1 .9h7.2a1 1 0 0 0 1-.9l.9-13.5" />
    <path d="M10 10.5v6M14 10.5v6" />
  {:else if name === "history"}
    <path d="M4 5v4.5h4.5" />
    <path d="M4.6 9.5A7.5 7.5 0 1 1 4 14" />
    <path d="M12 8v4.2l3 1.8" />
  {:else if name === "chevron_down"}
    <path d="M6 9.5 12 15.5 18 9.5" />
  {:else if name === "search"}
    <circle cx="11" cy="11" r="6" />
    <path d="M15.5 15.5 20 20" />
  {:else if name === "sun"}
    <circle cx="12" cy="12" r="4" />
    <path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6l1.4 1.4M17 17l1.4 1.4M18.4 5.6 17 7M7 17l-1.4 1.4" />
  {:else if name === "moon"}
    <path d="M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5Z" />
  {:else if name === "globe"}
    <circle cx="12" cy="12" r="8.5" />
    <path d="M3.5 12h17M12 3.5c-4.8 4.6-4.8 12.4 0 17M12 3.5c4.8 4.6 4.8 12.4 0 17" />
  {:else if name === "terminal"}
    <rect x="3.5" y="4.5" width="17" height="15" rx="1.5" />
    <path d="M7 9.5 10 12l-3 2.5M12.5 15H17" />
  {:else if name === "plus"}
    <path d="M12 5v14M5 12h14" />
  {:else if name === "key"}
    <circle cx="8" cy="14" r="4" />
    <path d="M11 11 19 3M16 6l2.5 2.5M13.5 8.5 16 11" />
  {:else}
    <path d="M4 3h13l3 3v15H4V3Z" />
    <circle cx="12" cy="12" r="2.6" />
  {/if}
</svg>

<style>
  .vault-ico {
    display: inline-block;
    flex-shrink: 0;
    vertical-align: middle;
  }
</style>
