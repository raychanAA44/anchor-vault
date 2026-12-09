<!-- Anchor Vault v4.4 · Toast 轻提示（R5.3b 顶部右偏安全避让）
     零居中遮罩弹窗——悬浮于顶栏下方右偏安全区，绝不遮挡左翼副栏 1-4 键帽、底沿操作栏与象限仪 X 轴。
-->
<script lang="ts">
  import { appState } from "../stores/appState.svelte";
</script>

{#if appState.toastVisible}
  <div id="toast" class="show toast-top" role="status" aria-live="polite">
    {appState.toastText}
  </div>
{/if}

<style>
  #toast.toast-top {
    top: calc(var(--h-topbar, 46px) + 2px);
    left: calc(50% + 270px);
    bottom: auto;
    transform: translateX(-50%);
  }
</style>
