<!-- Anchor Vault v4.4 · Toast 轻提示（S0）
     零居中遮罩弹窗——所有提示均为轻量 toast。
-->
<script lang="ts">
  import { appState } from "../stores/appState.svelte";

  const bottom = $derived(
    appState.consoleOpen
      ? appState.consoleH + 28 + 12
      : 28 + 14
  );
</script>

{#if appState.toastVisible}
  <div id="toast" class="show" role="status" aria-live="polite" style={`bottom:${bottom}px;`}>
    {appState.toastText}
  </div>
{/if}

<style>
  /* 样式已在 app.css #toast 定义，此处仅做过渡态 */
</style>
