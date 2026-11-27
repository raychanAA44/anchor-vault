# Anchor Vault · Phase 1 (V0.1) 细化开发工单与接口契约

> **阶段定位**：手感验证版（Single-Canvas MVP）  
> **核心目标**：用最快速度跑通“**二维资产矩阵 + 侧滑抽屉链式瞬移 + 万能搜索脱敏 + Excel/剪贴板极速导入**”，验证核心操作比 Excel 顺手十倍。

---

## 1. V0.1 严格范围边界（严禁越界开发）

为了保证 V0.1 快速高质量闭环，Coding Agents **必须严守以下边界**：
* **本期要做**：图核心数据结构、内存态 GraphStore（接本地沙盒明文 JSON 适配器，预留 `VaultStorage` Trait 供 V0.5 无缝替换加密壳）、单画布矩阵（含轴心切换与 `OUT` 折叠）、毛玻璃右侧抽屉（链式跳转 + 空白即隐藏）、`Cmd/Ctrl + K` 搜索与 `/mask` 脱敏、全画布拖拽 Excel/CSV 与粘贴解析 + `Staging Inbox` 暂存确认。
* **本期严禁提前偷做**：不写隐写加密与指纹解锁（留 V0.5）、不接 Sigma.js WebGL 星图（留 V0.2，顶部星图按钮先置灰标注 `V0.2` 占位）、不写 MCP Server（留 V0.8）、不写本地扫描器（留 V0.8）、不写移动端 HTML 胶囊（留 V1.0）。

---

## 2. 执行依赖拓扑（DAG）

```text
[WO-001 工程骨架与契约冻结]
        │
        ├──────────────────────────────┐
        ▼                              ▼
(Rust 线并行)                    (Svelte UX 线并行，先接 Mock)
[WO-002 内存图引擎与轴心投影]      [WO-004 单画布壳与指令脱敏栏]
        │                              │
        ▼                              ▼
[WO-003 离线表格/文本解析与暂存箱] [WO-005 虚拟滚动资产矩阵]
        │                              │
        │                              ▼
        │                        [WO-006 侧滑抽屉与链式瞬移]
        │                              │
        │                              ▼
        │                        [WO-007 万能拖拽导入条与暂存Diff]
        └──────────────┬───────────────┘
                       ▼
           [WO-008 前后端联调与Judge验收]
```

---

## 3. 冻结版 V0.1 Tauri IPC 接口契约

前端通过 `@tauri-apps/api/core` 的 `invoke` 调用以下标准指令，所有数据结构严格遵守 `schemas/graph.schema.json`：

```typescript
// --- 核心实体类型 ---
export type NodeType =
  | 'email' | 'phone' | 'card' | 'identity'
  | 'proxy' | 'server' | 'ssh_key' | 'person' | 'platform';

export type AccountStatus = 'active' | 'cooldown' | 'appealing' | 'out' | 'migrated';

export interface VaultNode {
  id: string;
  type: NodeType;
  label: string;              // 展示主标识，如 "rayyy@gmail.com" / "Visa *4829"
  alias_l0: string;           // 脱敏代号，如 "Email_01" / "Card_01"
  status: AccountStatus;
  isolation_group?: string;   // 隔离组标签，如 "work_us"
  region_tag?: string;        // 地区标签，如 "US" / "JP"
  attrs: Record<string, string>; // 动态扩展键值（空白不存储）
}

export interface VaultEdge {
  id: string;
  source_hub_id: string;      // 主轴核心节点 ID（通常为邮箱或手机）
  platform_id: string;        // 平台节点 ID（如 AWS / Google / Muse）
  linked_asset_ids: string[]; // 关联的其他资产节点 ID（卡、手机、使用者、IP）
  status: AccountStatus;
  account_meta: {
    username?: string;
    registered_at?: string;
    common_ip?: string;
    notes?: string;
  };
}

// --- 矩阵轴心投影返回结构 ---
export interface MatrixProjection {
  pivot_type: NodeType;       // 当前纵轴类型（默认 email）
  columns: VaultNode[];       // 横轴列（平台列表 + 特殊透视列如 User/Card）
  rows: Array<{
    hub: VaultNode;
    cells: Record<string, VaultEdge | null>; // key = platform_id
    linked_users: VaultNode[];
    linked_cards: VaultNode[];
    is_out: boolean;          // 用于前端默认沉底折叠
  }>;
}

// --- 暂存箱提案结构 ---
export interface MutationProposal {
  id: string;
  source: 'excel_import' | 'smart_paste' | 'manual_batch';
  summary: string;            // 如 "从 accounts.xlsx 解析出 12 个邮箱、4 个平台、28 条关联"
  created_at: number;
  add_nodes: VaultNode[];
  update_nodes: VaultNode[];
  add_edges: VaultEdge[];
  update_edges: VaultEdge[];
  warnings: string[];         // 如 "检测到 2 行带有 OUT 标记，已自动设为报废状态"
}

// --- 冻结的 Tauri Commands (V0.1 共 10 个) ---
export interface V01Commands {
  // 1. 获取按指定轴心投影的二维矩阵数据
  'vault_get_matrix': (args: { pivot_type: NodeType; include_out: boolean }) => Promise<MatrixProjection>;

  // 2. 获取单个节点及其全部 1 跳关联上下文（供右侧抽屉渲染与链式跳转）
  'vault_get_node_detail': (args: { node_id: string }) => Promise<{
    node: VaultNode;
    edges: VaultEdge[];
    connected_nodes: VaultNode[];
  }>;

  // 3. 获取指定交叉单元格（Edge）详情及所有关联资产胶囊
  'vault_get_edge_detail': (args: { edge_id: string }) => Promise<{
    edge: VaultEdge;
    source_hub: VaultNode;
    platform: VaultNode;
    linked_assets: VaultNode[];
  }>;

  // 4. 人类在抽屉内直接增改单个节点（人类显式单条编辑允许直写）
  'vault_upsert_node': (args: { node: VaultNode }) => Promise<VaultNode>;

  // 5. 人类在矩阵单元格或抽屉内直接增改单条平台关联边
  'vault_upsert_edge': (args: { edge: VaultEdge }) => Promise<VaultEdge>;

  // 6. 删除节点或边（级联安全检查）
  'vault_delete_entity': (args: { kind: 'node' | 'edge'; id: string }) => Promise<{ deleted_edge_count: number }>;

  // 7. 全局极速模糊搜索（支持尾号、别名、邮箱、平台、备注）
  'vault_search': (args: { query: string; limit?: number }) => Promise<Array<{
    kind: 'node' | 'edge';
    id: string;
    title: string;
    subtitle: string;
    status: AccountStatus;
    copy_value: string;
  }>>;

  // 8. 离线解析上传的 Excel/CSV 文件（生成列映射预览）
  'ingest_preview_table': (args: { file_path: string }) => Promise<{
    headers: string[];
    sample_rows: string[][];
    total_rows: number;
    suggested_mapping: Record<string, 'email' | 'user' | 'card' | 'platform' | 'ignore'>;
  }>;

  // 9. 提交映射配置或粘贴文本，生成 Staging Inbox 提案（绝不直写主库）
  'ingest_create_proposal': (args:
    | { mode: 'table'; file_path: string; mapping: Record<string, string> }
    | { mode: 'paste'; raw_text: string }
  ) => Promise<MutationProposal>;

  // 10. 暂存箱读取与人工确认合并/丢弃
  'staging_list': () => Promise<MutationProposal[]>;
  'staging_resolve': (args: { proposal_id: string; action: 'commit' | 'discard' }) => Promise<{ merged: boolean }>;
}
```

---

## 4. V0.1 逐项开发工单（可直接分发给 Agents）

### WO-001 · 工程脚手架、零外连加固与 Schema 冻结
* **负责人**：Architect Agent
* **前置依赖**：无
* **核心任务**：
  1. 使用 Tauri 2.0 + Svelte 5 + TypeScript + Tailwind CSS v4 + Bits UI 初始化 `anchor-vault/` 仓库。
  2. 将 `AGENTS.md` 写入仓库根目录。
  3. 配置 `src-tauri/tauri.conf.json`：窗口默认尺寸 `1280x800`、最小 `960x600`、深色标题栏沉浸风格（macOS `Overlay` titlebar）、CSP 严格写死 `default-src 'self'; connect-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'`。
  4. 创建 `schemas/graph.schema.json` 及 `schemas/fixtures/mock_vault_v01.json`（内置脱敏测试数据：包含 10 个邮箱含 `rayyy` / `wears-qq` / 2 个 `OUT` 账号、4 个平台 `微软/AWS/MUSE/GOOGLE`、3 个使用者、4 张银行卡、18 条交叉边）。
* **验收标准（DoD）**：
  * `pnpm tauri dev` 可启动深色空白窗口，DevTools Console 零报错。
  * 在前端尝试调用 `fetch('https://example.com')` 时被 CSP 策略直接拦截。

---

### WO-002 · Rust 内存图引擎、存储 Trait 与轴心投影
* **负责人**：Rust Core Agent
* **前置依赖**：WO-001
* **核心任务**：
  1. 在 `src-tauri/src/core/` 实现内存态 `GraphStore`（基于 `HashMap` 邻接索引，保障节点与边 $O(1)$ 读取）。
  2. 定义抽象持久化接口 `trait VaultStorage { fn load(&self) -> Result<VaultDoc>; fn save(&self, doc: &VaultDoc) -> Result<()>; }`，V0.1 实现 `PlainSandboxStorage`（仅读写应用沙盒下的 `dev_sandbox.json`，为 V0.5 加密容器实现零改动热插拔）。
  3. 实现 `vault_get_matrix` 轴心投影算法：支持以 `email`、`phone`、`card`、`person` 任意一类资产作为纵轴动态重构矩阵，自动把 `status == Out` 的行归类沉底。
  4. 实现 `vault_get_node_detail`、`vault_get_edge_detail`、`vault_upsert_node`、`vault_upsert_edge`、`vault_delete_entity`、`vault_search`（大小写不敏感、子串及银行卡尾号加权匹配）。
* **验收标准（DoD）**：
  * 编写覆盖全部 7 个命令及轴心反转逻辑的 `cargo test`，测试全部通过。
  * 构造 500 节点 / 1500 边压测数据，单次 `vault_get_matrix` 与 `vault_search` 耗时 `< 10ms`。

---

### WO-003 · 离线 Excel/CSV 与剪贴板解析器 + Staging Inbox
* **负责人**：Rust Core Agent
* **前置依赖**：WO-002
* **核心任务**：
  1. 引入纯本地表格解析库（`calamine` 解析 `.xlsx`，`csv` 解析 `.csv`），实现 `ingest_preview_table`：自动嗅探表头关键词（如“邮箱/Email”、“USER/谁在用”、“银行卡/Card”，其余列默认推荐为 `platform`）。
  2. 实现 `ingest_create_proposal`：
     * 表格模式：按用户确认的列映射批量生成节点与交叉边；若邮箱名末尾包含 `OUT`（大小写不敏感），自动清理后缀或打上 `status: "out"` 并写入 `warnings`。
     * 粘贴模式：纯离线正则拆解文本中的邮箱、手机号、银行卡号（4 位分组或 16 位）、IPv4 地址，生成候选节点提案。
  3. 实现内存态 `StagingInbox`（`staging_list` / `staging_resolve`），仅在收到 `action: "commit"` 时才做去重合并并触发 `VaultStorage::save`。
* **验收标准（DoD）**：
  * 导入包含 50 行数据、带 `OUT` 尾缀的测试 `.xlsx` 文件，生成的 `MutationProposal` 准确识别所有 `OUT` 状态且主库在 `commit` 前保持零变更。
  * 粘贴一段混杂邮箱、手机号和 IP 的乱序文本，准确提取字段并生成暂存提案。

---

### WO-004 · 单画布壳、44px 极简顶栏与全局指令/脱敏系统
* **负责人**：Svelte UX Agent
* **前置依赖**：WO-001（先用 `mock_vault_v01.json` 独立开发）
* **核心任务**：
  1. 构建唯一主画布 `src/App.svelte`：采用 Linear/Obsidian 暗黑配色（画布背景 `#09090B`，表面 `#111113`，边框 `rgba(255,255,255,0.08)`，等宽字体渲染账号/卡号/IP）。
  2. 构建 44px 顶部融合栏，**严格只放 5 个控件**：
     * ① 搜索触发框（显示 `搜索账号、卡尾号或输入 / 指令...  ⌘K`）
     * ② 轴心切换胶囊（`按邮箱 ▾`，下拉切换手机 / 银行卡 / 使用者）
     * ③ 视图切换段（`矩阵` 激活态 / `星图` 置灰带 `V0.2` Tooltip）
     * ④ 脱敏防窥图标按钮（快捷键 `Cmd/Ctrl + .`）
     * ⑤ `···` 系统收纳菜单（右上角附带暂存箱未审数字小红点/微光气泡）
  3. 实现全局 `MaskMode` Store：开启后，所有组件里的真实邮箱局部、手机号中间位、银行卡前 12 位、地址与备注瞬间切换为 `alias_l0` 或星号。
  4. 实现 Raycast 风格悬浮 `CommandBar.svelte`（`Cmd/Ctrl + K` 呼出）：上下键选择搜索结果，回车直接定位并滑出右侧抽屉，`Shift + Enter` 直接复制核心值；支持斜杠指令 `/mask`（切换脱敏）、`/add`（快速新建节点）、`/inbox`（打开暂存箱）。
* **验收标准（DoD）**：
  * 静默状态下人工计数顶栏及全局常驻交互元素，严格 `≤ 5` 个，无任何侧边栏。
  * `Cmd/Ctrl + K` 与 `Cmd/Ctrl + .` 全局快捷键响应 `< 16ms`。

---

### WO-005 · 虚拟滚动二维关联矩阵（MatrixCanvas）
* **负责人**：Svelte UX Agent
* **前置依赖**：WO-004
* **核心任务**：
  1. 基于 `@tanstack/svelte-table` + 虚拟滚动实现 `MatrixCanvas.svelte`。
  2. 列结构动态响应当前 `pivot_type`：首列冻结（固定宽度的轴心节点，如邮箱，点击整行行头滑出该资产详情），紧跟轻量关联摘要列（如 `USER`、`银行卡` 胶囊），右侧平铺所有自定义平台列，最右侧列头带极简 `+` 按钮用于快速新增平台列。
  3. 交叉单元格极简视觉编码：
     * `active`：微发光翡翠绿圆点（悬停显示用户名/绑定卡尾号轻量 Tooltip）
     * `cooldown` / `appealing`：琥珀黄呼吸点
     * `out`：低透明度灰色斜杠图标
     * 未注册（`null`）：静默空白，鼠标悬停浮现微弱 `+` 号，单击直接创建该“资产-平台”关联并滑出抽屉编辑
  4. 实现**十字高亮（Crosshair Highlight）**：鼠标悬停任意单元格时，极低对比度高亮当前整行与整列，视觉定位零费力。
  5. 底部提供折叠条 `已归档 / OUT 账号 (N)`，默认收起、半透明沉底，点击展开查看。
* **验收标准（DoD）**：
  * 加载 200 行 × 20 列压测数据，横向与纵向滚动帧率稳定 60fps，无闪烁。
  * 切换顶部轴心（如从“按邮箱”切到“按银行卡”），矩阵原地平滑重排。

---

### WO-006 · 毛玻璃侧滑抽屉与链式瞬移（InspectorDrawer）
* **负责人**：Svelte UX Agent
* **前置依赖**：WO-004
* **核心任务**：
  1. 实现 `InspectorDrawer.svelte`（宽度 400px~440px，毛玻璃微透背景，从右侧丝滑滑出，左侧矩阵保持可见并持续高亮当前聚焦节点/单元格）。
  2. 严格贯彻**“空白即隐藏”**：
     * 查看资产节点（如邮箱）时：顶部仅展示名称、状态切换胶囊、已有属性键值对，以及“已关联平台”和“互链资产”胶囊列表；底部提供 `+ 添加字段 / 关联` 菜单。
     * 查看交叉单元格（如 `rayyy → AWS`）时：展示该平台状态、用户名、常用 IP、关联的银行卡/手机/使用者胶囊、备注。
  3. 实现**抽屉内导航栈（Chain Navigation）**：点击抽屉内任意关联胶囊（例如在 `rayyy` 抽屉点绑定的 `Visa *4829`），不关抽屉、不弹新窗，直接在抽屉内推入 `Visa *4829` 详情页，顶部显示 `← rayyy` 返回按钮，同时同步高亮左侧矩阵中所有用到该卡的行。
  4. 所有字段支持点击即原地编辑（Inline Edit），失焦或回车自动保存，点击任意敏感值旁微型图标一键复制并弹出 1.5 秒轻提示。
* **验收标准（DoD）**：
  * 连续点击 `邮箱 → AWS 单元格 → 关联银行卡 → 另一关联邮箱` 实现 4 跳链式瞬移，并可通过 `←` 逐级无损回退。
  * 全程零居中 Modal 弹窗，零满屏空白输入框。

---

### WO-007 · 全画布万能导入条与暂存 Diff 确认箱
* **负责人**：Svelte UX Agent
* **前置依赖**：WO-004
* **核心任务**：
  1. 在 `App.svelte` 绑定全局 `dragover` / `drop`（监听 `.xlsx` / `.csv` 文件）与全局 `paste`（非输入框聚焦时触发）监听；拖入文件时全画布边缘亮起 2px 微光虚线框。
  2. 实现底部轻量浮出条 `IngestBar.svelte`：
     * 拖入表格时，展示前 3 行数据预览与极简列映射下拉胶囊（自动填入后端推荐的映射），点击「生成暂存提案」提交。
     * 全局粘贴文本时，直接解析生成提案并高亮右上角暂存箱数字气泡。
  3. 在右侧抽屉内复用同一个抽屉容器展示 `Staging Inbox`：清晰高亮新增节点（绿）、更新字段（蓝）与 `OUT` 自动识别警告（黄），提供「一键合并入库」与「丢弃」两个动作。
* **验收标准（DoD）**：
  * 从桌面直接拖入一份 `.xlsx` 文件，3 次点击内完成列映射、Diff 预览并合并渲染到矩阵中。
  * 丢弃暂存提案后，主矩阵数据纹丝不动。

---

### WO-008 · 前后端全量联调与 Judge V0.1 门禁验收
* **负责人**：Judge / Reviewer Agent（协同 Rust & Svelte Agents 修复缺陷）
* **前置依赖**：WO-003、WO-005、WO-006、WO-007
* **核心任务**：
  1. 将前端所有 Mock Adapter 切换为真实 Tauri `invoke` 调用。
  2. 执行《AGENTS.md》第 6 节全部 5 项硬核审计（零外连审计、5 控件计数、无侧边栏/无弹窗审查、无明文 `localStorage` 审查、类型与单测全绿）。
  3. 跑通完整用户故事：拖入 50 行带 `OUT` 的真实结构测试表 → 审批入库 → 切轴心按银行卡排查 → 抽屉内 3 跳链式查看 → `Cmd+K` 搜卡尾号复制 → `Cmd+.` 开启脱敏防窥 → 重启软件数据完整恢复。
* **验收标准（DoD）**：
  * 全部 V0.1 门禁项 100% 通过，输出《V0.1 验收报告》，方可解锁 Phase 2 (V0.2) 开发。

---

## 5. 后续阶段工单编号预留表（V0.2 → V1.0 衔接参考）

* **V0.2（拓扑完全体）**：`WO-010` Sigma.js 全局/局部星图 · `WO-011` 离线防关联冲突雷达 · `WO-012` Proxy/VPS/SSH 节点与全格式解析器 · `WO-013` 状态驱动申诉工坊（M5） · `WO-014` API/MCP 凭据子节点挂载（M6）。
* **V0.5（安全内核）**：`WO-020` Argon2id + XChaCha20 全内存加密替换 `VaultStorage` · `WO-021` 无头 PNG 隐写与单次触发生物识别/钥匙文件解锁 · `WO-022` 双生蜜罐卷与纸质 Recovery QR · `WO-023` 冷资产分块存储与登录态 `Env Lock`（M7）。
* **V0.8（AI 与哨兵）**：`WO-030` 本地 MCP Server（7 接口 + 定时限域令牌） · `WO-031` JIT 放行条与盲句柄替换引擎 · `WO-032` Rust 白名单扫描器与 4 项安全体检/明文粉碎（M9 轨道 A） · `WO-033` 零网络浏览器伴生插件与 Native Messaging（M9 轨道 B）。
* **V1.0（全场景发布）**：`WO-040` `< 300KB` 自解密单文件离线 HTML 胶囊（M4） · `WO-041` 手机端公钥加密单向回传快捷指令 · `WO-042` 30 分钟 0 字节外连抓包审计与全平台轻量签名构建。