# Anchor Vault — 数字身份拓扑与运行时凭据中枢 · 完整开发总纲（V0.1 → V1.0）

**文档版本**：v1.0（已收口 M1–M9 全能力与单画布反膨胀铁律）  
**适用对象**：PM、Architect Agent、Rust Core Agent、Svelte UX Agent、Bridge/Capsule Agent、Judge Agent

---

## 1. 产品愿景与核心定位

传统密码管理器（1Password / Bitwarden）以“单个网站条目”为数据孤岛，无法应对多账号操盘手与 AI Agent 时代的真实痛点。**Anchor Vault** 的本质是**面向多账号与本地 AI Agents 的“数字身份拓扑与运行时凭据中枢（Identity & Runtime Vault）”**：

* **资产轴心拓扑**：以核心底层资产（邮箱、手机号、银行卡、KYC/账单地址、代理 IP、VPS/SSH）为轴心，管理它们与各平台账号、API/MCP 密钥、浏览器登录态之间的网状互链关系。
* **极轻纯离线暗盒**：桌面主程序严守 **Zero Outbound Network（零主动外连）**，不做云端同步、不做在线测活，同时具备极强的**本地动态凭据感知与安全巡检能力**。
* **极简“查询 + 关联”双基点 UX**：底层承载 9 大硬核模块，前端严守单画布反膨胀铁律，彻底拒绝传统 B 端多菜单控制台，保持“打开 → 查一眼 / 顺线点一下 → 3 秒关掉”的极致爽感。

---

## 2. 全局不可违背红线（体系基石）

### 2.1 纯离线与安全架构铁律
1. **严格零外连**：Tauri CSP 写死 `connect-src 'none'`；Rust 后端严禁引入任何外发公网请求的 HTTP/Socket 客户端。
2. **全内存运行 + 冷热物理隔离**：弃用 SQLite 落盘模式（杜绝 `.wal`/`.shm` 碎片）。热图谱常驻内存（`< 1MB`），冷资产（登录态 JSON、SSH 私钥原文）Zstd 高压加密分块懒加载；关闭/休眠瞬间 `zeroize` 清零内存。
3. **Anti-InfoStealer 防误报原则**：Rust 本地扫描器严禁直接硬解 Chrome/Edge 加密 Cookies 数据库，避免触发杀毒软件木马拦截；活体浏览器登录态严格通过 `< 30KB` 无网络权限伴生插件经 Native Messaging 本地管道推送。
4. **AI 零信任写入闸**：任何外部 Agent、导入解析器或本地扫描器严禁直接修改主库，所有变更必须进入 `Staging Inbox` 经人类审核 Diff 确认落盘；登录态 JSON 严禁进入云端 LLM 上下文。

### 2.2 单画布 UX 反膨胀铁律
1. **Zero-Sidebar**：严禁左侧导航栏、底部 Tab 栏、多页面路由或统计 Dashboard。
2. **主界面 5 控件预算**：静默状态下，顶部 44px 融合栏内常驻控件严格 `≤ 5` 个（① `Cmd/Ctrl + K` 万能搜索/指令框、② 轴心切换胶囊、③ 视图开关 `矩阵/星图`、④ 一键脱敏防窥开关、⑤ `···` 系统与暂存角标）；下方 95% 面积纯粹留给主画布。
3. **空白即隐藏**：节点抽屉默认仅渲染已有数据与最核心的 2~3 个字段，冷门挂载项折叠在 `+ 添加关联/挂载项` 后。
4. **抽屉内链式瞬移**：禁止居中模态弹窗；所有详情在右侧毛玻璃抽屉展示，点击关联胶囊原地推入下一跳视图（左上角保留 `←` 返回），左侧主画布始终保持锚点高亮。

---

## 3. 九大核心模块设计蓝图（M1–M9）

### M1 · 图关系核心、多维轴心矩阵与 Obsidian 风格星图
* **底层节点-边模型**：
  * **核心资产节点（Hub）**：`email`、`phone`、`card`、`identity`、`proxy`、`server`、`ssh_key`、`person`。
  * **平台节点（Platform）**：用户自主扩展（AWS、Google、Microsoft、Muse 等）。
  * **关系边（Edge）**：矩阵中的每一个交叉单元格即一条连接资产与平台的带属性边。
* **账号生命周期状态机**：`Active`（正常）、`Cooldown`（冷却/受限）、`Appealing`（申诉中）、`OUT`（报废，矩阵默认半透明沉底折叠，图谱保留历史足迹防误用污染旧资产）、`Migrated`（已迁移）。
* **双模态画布**：
  * **二维矩阵**：支持一键切换纵轴透视（按邮箱 / 手机 / 银行卡 / 使用者 / 代理 / VPS）；交叉单元格以极简发光状态徽章呈现，悬停十字高亮。
  * **暗黑关系星图**：采用 WebGL 渲染 Obsidian 风格径向连线（按资产类型赋予荧光语义色），支持**全局图谱**与抽屉内**局部 2 跳星图**，点击任意资产一键高亮“爆炸半径”。

### M2 · 极轻内核与逆向思维单触发加密壳
* **底层不可攻破的一层内核**：热图谱经 `MessagePack + Zstd` 压缩，使用 **Argon2id（高内存硬度抗 GPU 爆破）+ XChaCha20-Poly1305** 加密为无文件头随机噪声块。
* **反常规单次触发解锁机制（用户严格只需 1 次动作）**：
  * **推荐默认组合 — 生物识别 + 无头图片隐写**：依托系统安全芯片（Secure Enclave / TPM）托管硬件 Pepper，按 1 次 Touch ID / Windows Hello（`< 0.3s`）解锁；密文隐写附加在普通高清 PNG 图片尾部，无任何 `.db`/`.kdbx` 特征头，离线拷走即废铁。
  * **可选模式 A — 任意日常文件当“物理钥匙”**：绑定电脑中某张普通照片/MP3，将其 SHA-256 哈希作为 256-bit 真随机密钥，拖拽进窗口 1 次解锁，免疫字典爆破。
  * **可选模式 B — 双生蜜罐卷（可否认加密）**：恒定体积（如 4MB）随机噪声容器内隐藏真库与逼真假库，不同单次触发进入不同库，其余字节填满不可区分随机噪声。
  * **离线备灾**：生成可打印纸质 Recovery QR 急救码，防止硬件损坏丢失访问权。

### M3 · AI 语义桥接与零信任授权层
* **三级脱敏语义导出**：
  * **L0（纯拓扑脱敏图）**：保留完整关系与风控状态，真实值全替换为确定性代号（如 `Email_A`、`Card_US_01`），零泄露发给云端大模型做风控规划。
  * **L1（任务级最小切片）**：仅导出目标 1 跳子图，自动剥离卡密、CVV、主密码。
  * **L2（受控执行载荷）**：内存级阅后即焚，严禁落盘。
  * 支持 Token 极省的 **Markdown-Graph 文本块**与标准 JSON Schema 双格式输出。
* **本地 MCP Server（仅监听本地 stdio / Unix Socket，默认关闭）**：
  * **分角色定时限域令牌（Scoped Lease）**：按 Agent 分配最小权限与有效时长（如 15 分钟自动失效）。
  * **JIT 实时单次放行条（`JitToast`）**：Agent 申请 L1/L2 数据时，屏幕角落弹出 1 行快捷确认条（指纹/空格单次放行、仅放行脱敏版、拒绝）。
  * **盲句柄注入（Blind Handle Injection）**：云端 LLM 仅拿到 60 秒有效的随机占位符 `{{VAULT_REF:token}}`，落键执行前由本机加密核心在内存中瞬间替换为真值，云端模型全程“盲操作”。
  * **防幻觉隔离闸（Staging Inbox）**：所有 AI 写入提案先入暂存箱，人工审核 Diff 后合库。

### M4 · 无 App 离线移动端寄生层
* **单文件自解密离线 HTML 胶囊（`< 300KB`）**：桌面端 `/export` 自动剥离冷资产块，仅将热图谱加密内联至单个零外链 `vault-mobile.html`（内置纯原生 WebCrypto API 解密器与极简搜索/脱敏 UI）。可直接丢进微信收藏/文件传输助手、Telegram Saved Messages 或系统文件 App，手机飞行模式下断网直开即查。
* **非对称公钥单向回传**：桌面端私钥永不出库，仅向手机输出公钥及 iOS Shortcuts / 离线微页模板。手机新录账号后本地公钥加密为短文本/二维码，贴回桌面端自动解密进入 `Staging Inbox`，手机端全程零主库泄露风险。

### M5 · 智能申诉工坊（状态驱动隐形模块）
* **事件时间轴（`incidents[]`）**：仅当账号切换至 `Cooldown` 或 `Appealing` 状态时，抽屉自动激活事件记录卡（触发时间、Error ID、Case ID、诱因标签、48 小时超时跟进置顶提醒）。
* **一键生成 L1 申诉证据包 + 发前一致性自检**：沿图谱自动抽取 1 跳佐证（注册邮箱、账单地区、发卡行与尾号、辅助手机地区、常用 IP 归属、第三方授权列表），自动剥离高敏卡密，并先产出一致性冲突警告（如账单地与最近登录 IP 地区漂移、未清理异常 OAuth 授权），再适配 Google / AWS / Stripe / Meta / Apple / Oracle 等平台申诉配方生成去机器味文案。

### M6 · API / MCP 凭据资产化
* 将 `API Key`、`MCP Token`、`OAuth Client`、`Webhook Secret` 作为三层子节点挂载于平台边下，纳入银行卡/邮箱“爆炸半径”审计（某卡停用或邮箱 `OUT` 时，立刻列出受波及的本地项目路径与 MCP 服务）。
* 支持复制 `.env`、`mcp.json` 或 cURL 片段直接全局粘贴，自动识别服务商并挂靠节点；支持导出带占位符的安全模板或由本地执行层动态注入环境变量。

### M7 · 登录态 JSON 托管与防关联环境锁
* **冷热分离**：`storageState.json` / Cookies 经 Zstd 高压加密写入冷资产分块，不拖慢热图谱启动，不污染移动端胶囊体积。
* **强制环境锁（`env_lock`）**：存入登录态必须绑定 `Proxy 节点` + `User-Agent 指纹` + `浏览器 Profile`；Agent 借出时环境不匹配直接熔断拒绝，杜绝环境漂移秒封。
* **借还闭环（Checkout → Check-in）**：通过本地 `0600` 临时 RAM 句柄或 IPC 交付给浏览器自动化引擎，任务结束后自动回写刷新后的最新 Cookie 并更新存活倒计时灯（绿/黄/红）。

### M8 · 网络基础设施静态拓扑与万能导入引擎
* **静态网络节点**：统一纳入 `Proxy`、`Server/VPS`、`SSH Key`（`.pem` 原文进冷资产块），向上挂靠云账号与扣款卡，向下锁定业务账号与登录态。
* **4 条纯离线静态风控规则**：
  1. 跨隔离组同卡 / 同手机 / 同 `/24` IP 网段碰撞预警；
  2. 账单地标签 vs 代理地区标签漂移提示；
  3. 跨隔离环境 SSH 私钥指纹复用审计；
  4. VPS / 静态住宅 IP / 银行卡到期静态倒计时提醒。
* **单一入口万能离线导入**：全画布任意位置 `Cmd/Ctrl + V` 或拖拽文件，纯本地自动分流解析 `socks5://` / Clash YAML、`~/.ssh/config` / `.pem` / `ssh` 命令行、`.xlsx` / `.csv`（含行尾 `OUT` 自动识别）、`.env` / `mcp.json` 及杂乱开通邮件文本；抽屉内支持一键反向复制拼装好的 `ssh` 或代理环境变量命令。

### M9 · 本地动态凭据扫描与安全巡检引擎（双轨无误报）
* **轨道 A（Rust 白名单安全扫描器）**：仅在用户授权白名单目录（`~/.ssh`、`~/.aws`、`~/Downloads`、指定代码区及浏览器 Profile 明文元数据）做只读扫描，识别散落私钥、`.env`、`mcp.json`、`storageState.json` 及浏览器 Profile 绑定邮箱。
* **轨道 B（零网络权限伴生插件）**：`< 30KB` Manifest V3 扩展，点击 1 下经 OS Native Messaging 管道将当前活体站点 Cookies + LocalStorage + 代理特征推送至主程序冷资产块并自动匹配节点。
* **4 项离线安全体检（告警直接挂在矩阵单元格角标与暂存气泡）**：
  1. **串号污染捕获**：同一浏览器 Profile 或项目目录同时残留两个隔离组账号凭据；
  2. **僵尸凭据清理**：已标记 `OUT` / `受限` 的账号在硬盘仍有残留缓存、Key 或 OAuth 配置；
  3. **明文裸奔告警与一键粉碎**：检出桌面/下载区散落的 `.pem`、恢复码、登录态，支持“加密吸入冷块 → 原路径多遍随机覆写粉碎”；
  4. **外部篡改与过期感知**：对比哈希与过期时间戳，及时提醒同步或刷新。

---

## 4. 前沿技术栈与仓库骨架

### 4.1 技术选型指标
* **桌面容器与核心**：Tauri 2.0 (Rust) —— 安装包目标 `< 10MB`，空闲内存 `< 40MB`。
* **前端框架与设计系统**：Svelte 5 (Runes) + TypeScript + Tailwind CSS v4 + Bits UI（对标 Linear / Raycast / Obsidian 暗黑质感）。
* **矩阵与星图引擎**：TanStack Table (Virtual) + Sigma.js (WebGL)。
* **加密与压缩原语**：`argon2` + `chacha20poly1305` + `rmp-serde` + `zstd` + `zeroize`。

### 4.2 标准代码仓库结构
```text
anchor-vault/
├── AGENTS.md                        # 仓库最高红线与多 Agent 验收协议
├── schemas/                         # 唯一事实源：graph.schema.json / mcp-tools.schema.json / fixtures/
├── src-tauri/src/
│   ├── core/                        # 内存图引擎、轴心投影、静态风控雷达 (M1, M8)
│   ├── crypto/                      # Argon2id/XChaCha20、PNG隐写、双生蜜罐卷、冷热分块 (M2, M7)
│   ├── ingest/                      # Excel/CSV、SSH、Proxy、.env/mcp.json 离线解析与 Staging Inbox (M6, M8)
│   ├── mcp/                         # 本地 stdio/Unix Socket MCP Server、JIT 调度与盲句柄 (M3, M5)
│   ├── sentinel/                    # 白名单扫描、安全体检、文件粉碎与 Native Messaging 宿主 (M9)
│   └── capsule/                     # 单文件离线 HTML 胶囊打包器与公钥回传解包 (M4)
├── src/lib/
│   ├── stores/                      # Graph、Pivot、MaskMode、StagingInbox 状态管理
│   ├── canvas/                      # MatrixCanvas.svelte / GraphCanvas.svelte
│   └── overlay/                     # InspectorDrawer / CommandBar / IngestBar / JitToast
├── src/App.svelte                   # 唯一单画布主入口（顶栏控件严格 <= 5）
└── packages/
    ├── browser-bridge/              # < 30KB 零网络权限伴生插件 (M9 轨道 B)
    └── mobile-capsule-ui/           # 内联至离线 HTML 的微型 WebCrypto 前端 (M4)
```

---

## 5. 核心数据契约与 MCP 接口规范

### 5.1 图数据与冷热分离 Schema 摘要
```json
{
  "meta": {
    "version": "1.0",
    "vault_id": "uuid",
    "cold_blobs_index": {
      "blob_id": { "kind": "session_json | ssh_key", "size_bytes": 12480, "sha256": "...", "updated_at": 1764100000 }
    }
  },
  "nodes": [
    {
      "id": "node_email_01",
      "type": "email | phone | card | identity | proxy | server | ssh_key | person | platform",
      "label": "rayyy@gmail.com",
      "alias_l0": "Email_A",
      "status": "active | cooldown | appealing | out | migrated",
      "isolation_group": "work_us",
      "region_tag": "US",
      "attrs": { "recovery_hint": "...", "expires_at": "2027-08" },
      "cold_ref": null
    }
  ],
  "edges": [
    {
      "id": "edge_01",
      "source_hub_id": "node_email_01",
      "platform_id": "node_plat_aws",
      "linked_asset_ids": ["node_card_01", "node_phone_01", "node_proxy_us01", "node_person_ray"],
      "status": "active | cooldown | appealing | out",
      "account_meta": { "username": "ray_aws", "registered_at": "2025-03", "common_ip": "US-West", "notes": "" },
      "incidents": [
        { "id": "inc_1", "error_id": "...", "case_id": "...", "trigger_tags": ["ip_drift"], "opened_at": 1764000000, "followup_due": 1764172800 }
      ],
      "runtime_secrets": [
        { "id": "sec_1", "kind": "api_key | mcp_token | oauth", "name": "OPENAI_API_KEY", "scopes": ["read"], "encrypted_value": "...", "local_paths": ["~/proj/.env"] }
      ],
      "session_binding": {
        "cold_blob_id": "blob_sess_01",
        "env_lock": { "proxy_node_id": "node_proxy_us01", "ua_hash": "sha256_...", "browser_profile": "Profile 2" },
        "captured_at": 1764090000,
        "expires_at": 1766682000
      }
    }
  ]
}
```

### 5.2 本地 MCP Server 七大标准接口契约
| 接口名称 | 权限分级 | 调用场景 | 硬安全边界 |
| :--- | :--- | :--- | :--- |
| `vault_query_topology` | L0 脱敏 | 查关联关系、看账号状态分布 | 永远只出代号与图结构，零明文 |
| `vault_check_collision` | L0 脱敏 | 注册或换绑前排查同卡/同手机/同 `/24` 段冲突 | 只读风控雷达 |
| `vault_build_appeal_pack` | L1 切片 | 打包指定账号 1 跳申诉证据与一致性自检项 | 触发 1 次 JIT 确认，剥离卡密与 CVV |
| `vault_request_credential` | L2 句柄 | 获取账单信息、API Key 或 MCP 凭据 | 优先返回 60 秒盲句柄，本机执行层内存替换 |
| `vault_checkout_session` | L2 本地专享 | 浏览器 Agent 借出登录态 `storageState.json` | 校验 `env_lock`；仅走本地 `0600` RAM 句柄/IPC，严禁进云端 LLM |
| `vault_checkin_session` | 受控回写 | 自动化任务后回传刷新过的最新登录态 | 校验指纹与域名无串号后覆盖冷资产块 |
| `vault_propose_mutation` | 暂存写入 | AI 录入新账号、导入 `.env`、更新 Case ID | 强制进入人类可见的 `Staging Inbox` Diff |

---

## 6. 分阶段交付路线与验收门禁（V0.1 → V1.0）

| 阶段 | 版本定位 | 覆盖模块 | 核心验收门禁（DoD） |
| :--- | :--- | :--- | :--- |
| **Phase 1 (V0.1)** | 单画布手感验证版 | M1（矩阵 + 抽屉 + 脱敏）、M8（Excel/CSV 与基础粘贴导入）、Staging Inbox | 顶栏控件 `≤ 5`、零侧边栏/零弹窗；50 行 Excel 30 秒入库；矩阵 60fps；抽屉支持 4 跳链式瞬移与回退。 |
| **Phase 2 (V0.2)** | 拓扑与运维完全体 | M1（WebGL 星图 + 冲突雷达）、M5（申诉工坊）、M6（API/MCP 凭据）、M8（Proxy/VPS/SSH 与全格式解析） | 500 节点矩阵/星图切换 `< 200ms`；跨组同卡/同段 IP 实时标红；拖入 `.ssh/config`/`.env` 精准拆解；申诉包零卡密泄露。 |
| **Phase 3 (V0.5)** | 逆向安全内核落地 | M2（Argon2id/XChaCha20 全内存容器、PNG 隐写、生物识别/钥匙图、蜜罐卷、急救 QR）、M7（冷存储与 Env Lock） | 磁盘无明文/无 SQLite；隐写文件无魔数头；1 次触发解锁 `< 500ms`；20 份 1MB 登录态压缩率 `> 80%` 且不拖慢启动。 |
| **Phase 4 (V0.8)** | AI 桥接与本地哨兵 | M3（本地 MCP 7 接口 + JIT + 盲句柄）、M9（双轨本地扫描、4 项安全体检、明文粉碎、`<30KB` 伴生插件） | MCP 越权拦截生效、Env Lock 不匹配熔断；`/scan` 3 秒检出 `OUT` 僵尸凭据与裸奔 `.pem` 并可吸入粉碎；安全软件零误报。 |
| **Phase 5 (V1.0)** | 无 App 移动端与加固发布 | M4（`< 300KB` 离线 HTML 胶囊 + 公钥回传快捷指令）、全量压测与签名构建 | 手机飞行模式下微信/系统浏览器正常解锁检索胶囊；手机回传密文成功入暂存箱；30 分钟全流程抓包对外流量严格 `0` 字节。 |

---

## 7. PM 多 Agent 派单治理协议

1. **契约先行**：Phase 1 启动时，必须先合并 Architect Agent 提交的 `AGENTS.md` 与 `schemas/`，审阅无误后再并行启动 `Rust Core Agent` 与 `Svelte UX Agent`。
2. **严格执行工单边界**：每次派单只发放当前 Phase 的细化工单（参考 `V0.1_WORK_ORDERS.md`），明确写出“本期严禁提前偷做”清单，防止 Agent 过度设计。
3. **每阶段必过 Judge 三连杀**：合并主分支前强制核查——① 有没有偷加侧边栏/新页面？② 有没有居中大弹窗或满屏空表单？③ 有没有引入任何外连网络依赖？触犯任一条直接打回。