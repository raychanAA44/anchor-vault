<!-- Anchor Vault v4.4 · 资产库视图（S2）
     视觉权威源：mm4.4..html .vault-grid 段
     规格书：CH-03 §3.2 / CH-02 §2.4 field_history 契约

     布局：三栏定屏
       左栏 (210px)   · 严格父子分层目录
       中栏 (300px)   · 百条级高密清单
       右栏 (1fr)     · 结果优先本体页 + 右侧弹出历史抽屉
-->
<script lang="ts">
  import { appState, showToast } from "../stores/appState.svelte";
  import { t } from "../i18n";

  // ---- 类型 ----
  interface FieldHistory { field: string; old_val: string; new_val: string; ts: number; }
  interface VaultRecord {
    id: string; code: string; name: string; cat: string; group: string;
    region: string; status: "ok" | "warn" | "err" | "banned" | "cooldown";
    email: string; card_last4: string; password: string; api_key: string;
    history: FieldHistory[];
    [key: string]: unknown;   // 允许字符串索引，支持 field_history 动态读写
  }

  // ---- Mock 数据（开发态，后续由 Rust IPC 替换） ----
  const mockRecords: VaultRecord[] = [
    {
      id: "a-1", code: "ST", name: "Stripe · DE",     cat: "Finance", group: "Overseas A", region: "US-DE", status: "ok",
      email: "ops@anchor.studio", card_last4: "1185", password: "Anchor_Stri#2026", api_key: "rk_live_51Pq…",
      history: [
        { field: "password", old_val: "Anchor_Stri#2025", new_val: "Anchor_Stri#2026", ts: 1748822400 },
        { field: "api_key",  old_val: "rk_live_49Lm…",   new_val: "rk_live_51Pq…",   ts: 1748736000 },
      ],
    },
    {
      id: "a-2", code: "AW", name: "AWS · us-east-1", cat: "Cloud",   group: "Overseas A", region: "US-CA", status: "ok",
      email: "rayyy@gmail.com", card_last4: "4829", password: "Anchor_Aws#2026", api_key: "AKIAIOSFODNN7…",
      history: [
        { field: "password", old_val: "Aws_Init2025#88", new_val: "Anchor_Aws#2026", ts: 1747872000 },
      ],
    },
    {
      id: "a-3", code: "OA", name: "OpenAI · Main",   cat: "AI",      group: "Daily",      region: "US-CA", status: "err",
      email: "rayyy@gmail.com", card_last4: "4829", password: "Anchor_Open#2026", api_key: "sk-proj-9aK4…",
      history: [
        { field: "password", old_val: "Op_Legacy#99",    new_val: "Anchor_Open#2026", ts: 1746662400 },
      ],
    },
    {
      id: "a-4", code: "OC", name: "Oracle · Tokyo",  cat: "Cloud",   group: "APAC Node",  region: "JP-TYO", status: "warn",
      email: "jinnan@outlook.jp", card_last4: "9910", password: "Anchor_Orac#2026", api_key: "138.2.44.19",
      history: [],
    },
    {
      id: "a-5", code: "OB", name: "Oracle · Old-US", cat: "Cloud",   group: "Overseas A", region: "US-CA", status: "banned",
      email: "rayyy@gmail.com", card_last4: "4829", password: "Old_Banned#24", api_key: "",
      history: [],
    },
  ];

  const categories = ["All", "Finance", "Cloud", "AI"];

  // ---- UI 状态 ----
  let selectedCat = $state("All");
  let selectedId  = $state("a-1");
  let showHistory = $state(false);

  // 编辑状态：当前正在编辑哪个字段（null = 不在编辑）
  let editingField = $state<string | null>(null);
  let editingValue = $state("");

  // 过滤后的清单
  const list = $derived(
    selectedCat === "All" ? mockRecords : mockRecords.filter(r => r.cat === selectedCat)
  );
  const selectedRecord = $derived(list.find(r => r.id === selectedId) ?? list[0]);

  // S6：从图谱双击 / 命令面板定位到指定档案
  $effect(() => {
    const fid = appState.focusVaultId;
    if (!fid) return;
    const rec = mockRecords.find((r) => r.id === fid);
    if (rec) {
      selectedCat = "All";
      selectedId = rec.id;
      showToast(t("gr_open_vault"));
    } else {
      showToast(t("palette_no_asset"));
    }
    appState.focusVaultId = null;
  });

  // ---- 防窥辅助 ----
  function masked(v: string): string {
    return appState.mask ? "••••••" : v;
  }
  function maskField(v: string): string {
    // 高敏字段：常态掩码（密码/卡号/API Key）
    return "••••••••••••";
  }

  // ---- 原地编辑 ----
  function startEdit(field: string, currentVal: string) {
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    editingField = field;
    editingValue = currentVal;
  }
  function commitEdit(record: VaultRecord, field: string) {
    if (!editingField) return;
    // 在 mock 中压栈历史（生产走 Rust IPC vault_upsert_node）
    const old = String(record[field] ?? "");
    if (editingValue !== old) {
      record.history.unshift({ field, old_val: old, new_val: editingValue, ts: Math.floor(Date.now() / 1000) });
      record[field] = editingValue;
      showToast(`已保存 · ${field}`);
    }
    editingField = null;
  }
  function cancelEdit() { editingField = null; }

  // ---- 隐私复制 ----
  function copyField(val: string, label: string) {
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    navigator.clipboard?.writeText(val).catch(() => {});
    showToast(`${t("copied")}: ${label}`);
  }

  // ---- 历史行恢复 ----
  function restoreHistory(record: VaultRecord, h: FieldHistory) {
    const current = String(record[h.field] ?? "");
    record.history.unshift({ field: h.field, old_val: current, new_val: h.old_val, ts: Math.floor(Date.now() / 1000) });
    record[h.field] = h.old_val;
    showToast(`已恢复 · ${h.field}`);
  }

  function formatTs(ts: number): string {
    const d = new Date(ts * 1000);
    return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,"0")}-${String(d.getDate()).padStart(2,"0")}`;
  }
</script>

<!-- 次级工具栏 40px -->
<div class="sub-bar">
  <div style="display:flex;align-items:center;gap:8px;">
    <strong class="sub-title">{t("nav_va")}</strong>
    <!-- 分类快速切换 -->
    <div class="seg" role="tablist">
      {#each categories as cat}
        <button class="seg-b" class:on={selectedCat === cat}
          role="tab" aria-selected={selectedCat === cat}
          onclick={() => { selectedCat = cat; selectedId = list[0]?.id ?? selectedId; }}>
          {cat}
          <span class="f-mono" style="color:var(--t-4);font-size:10px;">
            {cat === "All" ? mockRecords.length : mockRecords.filter(r => r.cat === cat).length}
          </span>
        </button>
      {/each}
    </div>
  </div>
  <div style="display:flex;gap:6px;">
    <!-- 高密表/标准卡切换占位（S2 阶段固定高密表） -->
    <span class="tag">高密表</span>
    <button class="btn btn-xs" title="批量操作（后续实现）">批量操作</button>
  </div>
</div>

<!-- 三栏主体 -->
<div class="vault-grid">

  <!-- 左栏：父子分层目录 -->
  <aside class="v-col v-col-left" aria-label={t("va_dirs")}>
    <div class="v-col-head">{t("va_dirs")}</div>
    <div class="v-body">
      <!-- 父级目录 -->
      {#each categories as cat}
        {@const count = cat === "All" ? mockRecords.length : mockRecords.filter(r => r.cat === cat).length}
        <button class="v-parent"
          class:on={selectedCat === cat && !list.find(r => r.id === selectedId)}
          onclick={() => { selectedCat = cat; selectedId = list[0]?.id ?? selectedId; }}>
          <span>{cat}</span>
          <span class="f-mono v-count">{count}</span>
        </button>
        <!-- 子目录：在选中分类下展示分组 -->
        {#if selectedCat === cat && cat !== "All"}
          {#each [...new Set(list.map(r => r.group))] as grp}
            <div class="v-child">{grp}</div>
          {/each}
        {/if}
      {/each}
    </div>
  </aside>

  <!-- 中栏：高密清单 -->
  <section class="v-col v-col-mid" aria-label={t("va_list")}>
    <div class="v-col-head">
      {t("va_list")}
      <span class="f-mono" style="color:var(--t-4);font-size:11px;font-weight:400;">({list.length})</span>
    </div>
    <div class="v-body" role="list">
      {#each list as r (r.id)}
        <button class="v-item" class:on={r.id === selectedId}
          onclick={() => { selectedId = r.id; showHistory = false; editingField = null; }}
          aria-label={`${r.name} · ${r.region}`}>
          <div class="v-item-name">
            {masked(r.name)}
            {#if r.status === "err" || r.status === "banned"}
              <span class="dot-err" title={t("risk_banned")}></span>
            {:else if r.status === "warn"}
              <span class="dot-warn" title={t("risk_dormant")}></span>
            {/if}
          </div>
          <div class="v-item-sub f-mono">{r.region} · {r.group}</div>
        </button>
      {/each}
    </div>
  </section>

  <!-- 右栏：结果优先本体页 + 历史抽屉 -->
  <section class="v-col v-col-right" aria-label={t("va_detail")}>
    {#if selectedRecord}
      <!-- 右栏次级工具栏 -->
      <div class="v-col-head" style="justify-content:space-between;">
        <div style="display:flex;align-items:center;gap:8px;">
          <span class="tag">{selectedRecord.group}</span>
          <span class="tag tag-{selectedRecord.status === 'ok' ? 'ok' : selectedRecord.status === 'warn' ? 'w' : 'r'}">
            {#if selectedRecord.status === "ok"}{t("risk_isolated")}
            {:else if selectedRecord.status === "warn"}{t("risk_dormant")}
            {:else if selectedRecord.status === "banned"}{t("risk_banned")}
            {:else if selectedRecord.status === "err"}风险{/if}
          </span>
        </div>
        <div style="display:flex;gap:5px;">
          <!-- 历史抽屉开关 -->
          {#if selectedRecord.history.length > 0}
            <button class="btn btn-xs" class:btn-gold={showHistory}
              onclick={() => { showHistory = !showHistory; }}>
              {t("va_history")} ({selectedRecord.history.length})
            </button>
          {/if}
          <!-- 局部关联透视（占位） -->
          <button class="btn btn-xs" title="局部关联透视">联 N</button>
        </div>
      </div>

      <!-- 本体内容区 + 历史抽屉并排 -->
      <div class="v-detail-wrap">

        <!-- 主体字段区 -->
        <div class="v-detail-body">

          <!-- 主标题 -->
          <div class="v-main-title">{masked(selectedRecord.name)}</div>
          <div class="f-mono v-region-line">{selectedRecord.region} · {selectedRecord.cat}</div>

          <!-- 字段表：每行 32px 锁死，0px 抖动 -->
          <div class="field-table">

            <!-- 邮箱（非高敏，直显） -->
            <div class="sh-row">
              <span class="sh-k">Email</span>
              <div class="sh-cell">
                {#if editingField === "email"}
                  <input class="sh-input" bind:value={editingValue}
                    onblur={() => commitEdit(selectedRecord, "email")}
                    onkeydown={(e) => { if (e.key === "Enter") commitEdit(selectedRecord, "email"); if (e.key === "Escape") cancelEdit(); }}
                    aria-label="编辑 Email" />
                {:else}
                  <span class="sh-val" onclick={() => startEdit("email", selectedRecord.email)}
                    title="点击编辑" role="button" tabindex="0"
                    onkeydown={(e) => { if (e.key === "Enter") startEdit("email", selectedRecord.email); }}>
                    {masked(selectedRecord.email)}
                  </span>
                {/if}
              </div>
              <button class="cp" onclick={() => copyField(selectedRecord.email, "Email")}
                aria-label={t("masked_copy")}>
                {t("va_copy")}
              </button>
            </div>

            <!-- 密码（高敏，常态掩码） -->
            <div class="sh-row">
              <span class="sh-k">{t("copy_pwd")}</span>
              <div class="sh-cell">
                {#if editingField === "password"}
                  <input class="sh-input" bind:value={editingValue}
                    onblur={() => commitEdit(selectedRecord, "password")}
                    onkeydown={(e) => { if (e.key === "Enter") commitEdit(selectedRecord, "password"); if (e.key === "Escape") cancelEdit(); }}
                    aria-label="编辑密码" />
                {:else}
                  <span class="sh-val" onclick={() => startEdit("password", selectedRecord.password)}
                    title="点击编辑" role="button" tabindex="0"
                    onkeydown={(e) => { if (e.key === "Enter") startEdit("password", selectedRecord.password); }}>
                    {maskField(selectedRecord.password)}
                  </span>
                {/if}
              </div>
              <div style="display:flex;gap:3px;">
                <button class="cp" onclick={() => copyField(selectedRecord.password, t("copy_pwd"))}
                  aria-label={t("masked_copy")}>{t("va_copy")}</button>
              </div>
            </div>

            <!-- API Key（高敏，常态掩码，可选） -->
            {#if selectedRecord.api_key}
              <div class="sh-row">
                <span class="sh-k">{t("copy_key")}</span>
                <div class="sh-cell">
                  {#if editingField === "api_key"}
                    <input class="sh-input" bind:value={editingValue}
                      onblur={() => commitEdit(selectedRecord, "api_key")}
                      onkeydown={(e) => { if (e.key === "Enter") commitEdit(selectedRecord, "api_key"); if (e.key === "Escape") cancelEdit(); }}
                      aria-label="编辑 API Key" />
                  {:else}
                    <span class="sh-val" onclick={() => startEdit("api_key", selectedRecord.api_key)}
                      title="点击编辑" role="button" tabindex="0"
                      onkeydown={(e) => { if (e.key === "Enter") startEdit("api_key", selectedRecord.api_key); }}>
                      {maskField(selectedRecord.api_key)}
                    </span>
                  {/if}
                </div>
                <button class="cp" onclick={() => copyField(selectedRecord.api_key, t("copy_key"))}
                  aria-label={t("masked_copy")}>{t("va_copy")}</button>
              </div>
            {/if}

            <!-- 卡号末四位（非高敏显示，仅末四） -->
            <div class="sh-row">
              <span class="sh-k">Card</span>
              <div class="sh-cell">
                <span class="sh-val f-mono" style="color:var(--t-3);">
                  •••• •••• •••• {selectedRecord.card_last4}
                </span>
              </div>
              <span class="tag">{t("masked_copy")}</span>
            </div>

          </div>
          <!-- end field-table -->

        </div>
        <!-- end v-detail-body -->

        <!-- 历史抽屉（右侧滑出，0px 抖动） -->
        {#if showHistory && selectedRecord.history.length > 0}
          <aside class="history-drawer" aria-label="字段历史版本">
            <div class="history-head">
              <span>{t("va_history")}</span>
              <button class="lnk btn-xs" onclick={() => { showHistory = false; }}>收起</button>
            </div>
            <div class="history-body">
              {#each selectedRecord.history as h, i (i)}
                <div class="history-row">
                  <div class="h-meta f-mono">
                    <span class="h-field">{h.field}</span>
                    <span class="h-ts">{formatTs(h.ts)}</span>
                  </div>
                  <div class="h-val f-mono">{maskField(h.old_val)}</div>
                  <div style="display:flex;gap:3px;margin-top:3px;">
                    <button class="cp" onclick={() => copyField(h.old_val, `旧值 ${h.field}`)}
                      aria-label="复制旧值">{t("va_copy")}</button>
                    <button class="cp" onclick={() => restoreHistory(selectedRecord, h)}
                      aria-label="恢复此版本">恢复</button>
                  </div>
                </div>
              {/each}
            </div>
          </aside>
        {/if}

      </div>
      <!-- end v-detail-wrap -->

    {:else}
      <div class="v-empty">
        <span class="f-mono" style="color:var(--t-4);font-size:11.5px;">暂无档案</span>
      </div>
    {/if}
  </section>

</div>

<style>
/* ---- 次级工具栏内标题 ---- */
.sub-title { font-size: 12px; font-weight: 600; color: var(--t-1); }

/* ---- 三栏网格布局 ---- */
.vault-grid {
  display: grid;
  grid-template-columns: 210px 300px 1fr;
  flex: 1; min-height: 0; overflow: hidden;
}

/* ---- 通用栏容器 ---- */
.v-col {
  display: flex; flex-direction: column;
  min-height: 0; overflow: hidden;
  border-right: 1px solid var(--l-1);
}
.v-col:last-child { border-right: none; }

.v-col-head {
  height: var(--h-subbar); flex-shrink: 0;
  display: flex; align-items: center; gap: 8px;
  padding: 0 14px;
  font-size: 12px; font-weight: 600; color: var(--t-2);
  border-bottom: 1px solid var(--l-1);
  background: var(--bg-1);
}

.v-body { flex: 1; overflow-y: auto; padding: 8px 0; }

/* ---- 左栏：目录 ---- */
.v-col-left { background: var(--bg-1); }

.v-parent {
  display: flex; align-items: center; justify-content: space-between;
  width: 100%; text-align: left;
  padding: 7px 14px; cursor: pointer; font-size: 13px; color: var(--t-2);
  font-weight: 600; border-radius: 2px; transition: background 0.13s;
  border: none; background: transparent; font-family: var(--font-serif);
}
.v-parent:hover { background: var(--hov); }
.v-parent.on    { background: var(--act); box-shadow: inset 2px 0 0 var(--gold); color: var(--t-1); }
.v-count { font-size: 10.5px; color: var(--t-4); }

.v-child {
  padding: 4px 14px 4px 30px;
  font-size: 12px; color: var(--t-4); cursor: pointer;
  transition: color 0.13s;
}
.v-child:hover { color: var(--t-2); }

/* ---- 中栏：高密清单 ---- */
.v-col-mid { background: var(--bg-0); }

.v-item {
  display: block; width: 100%; text-align: left;
  padding: 8px 14px; cursor: pointer;
  border: none; border-bottom: 1px solid var(--l-1); border-left: 2px solid transparent;
  background: transparent; font-family: var(--font-serif);
  transition: background 0.13s;
}
.v-item:hover { background: var(--hov); }
.v-item.on {
  background: var(--act);
  box-shadow: inset 2px 0 0 var(--gold);
  border-left-color: var(--gold);
}

.v-item-name {
  font-size: 13px; font-weight: 500; color: var(--t-1);
  display: flex; align-items: center; gap: 6px;
}
.v-item-sub { font-size: 10.5px; color: var(--t-4); margin-top: 2px; }

/* ---- 右栏：本体页 ---- */
.v-col-right { background: var(--bg-1); }

.v-detail-wrap {
  flex: 1; min-height: 0;
  display: flex; overflow: hidden;
}

.v-detail-body {
  flex: 1; min-width: 0; overflow-y: auto;
  padding: 14px 20px;
}

.v-main-title { font-size: 17px; font-weight: 600; color: var(--t-1); margin-bottom: 4px; }
.v-region-line { font-size: 11px; color: var(--t-4); margin-bottom: 14px; }

/* ---- 字段表（0px 抖动，统一 32px 行高） ---- */
.field-table { display: flex; flex-direction: column; }

.sh-row {
  display: grid;
  grid-template-columns: 86px 1fr auto;
  align-items: center; gap: 8px;
  height: var(--h-row);
  padding: 0 2px;
  border-bottom: 1px solid var(--l-1);
}
.sh-k { font-size: 11px; color: var(--t-4); white-space: nowrap; }
.sh-cell { min-width: 0; height: var(--h-cell); display: flex; align-items: center; }

/* sh-val / sh-input 已在 app.css 定义，此处继承 */

/* ---- 历史抽屉（右侧滑出） ---- */
.history-drawer {
  width: 220px; flex-shrink: 0;
  display: flex; flex-direction: column;
  border-left: 1px solid var(--l-1);
  background: var(--bg-0); overflow: hidden;
  animation: drawer-slide 0.18s ease-out;
}
@keyframes drawer-slide {
  from { transform: translateX(16px); opacity: 0; }
  to   { transform: translateX(0);    opacity: 1; }
}

.history-head {
  height: var(--h-subbar); flex-shrink: 0;
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 12px; font-size: 11.5px; font-weight: 600; color: var(--t-2);
  border-bottom: 1px solid var(--l-1); background: var(--bg-1);
}

.history-body { flex: 1; overflow-y: auto; padding: 6px 0; }

.history-row {
  padding: 7px 12px;
  border-bottom: 1px solid var(--l-1);
}
.h-meta {
  display: flex; justify-content: space-between; align-items: center;
  margin-bottom: 4px;
}
.h-field { font-size: 10.5px; color: var(--gold); font-weight: 500; }
.h-ts    { font-size: 10px; color: var(--t-4); }
.h-val   { font-size: 11px; color: var(--t-3); word-break: break-all; }

/* ---- 空态 ---- */
.v-empty {
  flex: 1; display: flex; align-items: center; justify-content: center;
}
</style>
