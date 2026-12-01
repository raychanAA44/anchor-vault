/**
 * Anchor Vault v4.4 · 关联图谱数据与布局模型（S4）
 *
 * 纯前端开发态 Mock，后续由 Rust `vault_graph_projection` 投影替换。
 * 本文件不依赖任何第三方力学库：数据、布局、命中索引全部自实现。
 */

export type EntityKind =
  | "identity"
  | "email"
  | "phone"
  | "address"
  | "card"
  | "account"
  | "proxy"
  | "ip"
  | "container"
  | "key";

export type RiskKind = "ok" | "taint" | "shadow" | "conflict";
export type EdgeKind = "ok" | "taint" | "shadow" | "conflict";
export type GraphFilter = "all" | "taint" | "shadow" | "conflict";
export type LayoutMode = "force" | "layered" | "wells";

export interface GraphNode {
  id: string;
  label: string;
  kind: EntityKind;
  risk: RiskKind;
  group: string;
  layer: 0 | 1 | 2 | 3;
  mass: number;
  detail: string;
  vaultId?: string;
  sensitive?: boolean;
  pinned?: boolean;
  // 物理状态
  x: number;
  y: number;
  vx: number;
  vy: number;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  kind: EdgeKind;
  relation: string;
}

export interface GraphGroup {
  id: string;
  label: string;
  cx: number;
  cy: number;
}

export interface ActiveSet {
  nodes: Set<string>;
  edges: Set<string>;
  depth: Map<string, number>;
  roots: string[];
  desc: string;
}

export const GROUPS: GraphGroup[] = [
  { id: "overseas", label: "Overseas A", cx: -620, cy: -220 },
  { id: "daily",    label: "Daily",      cx:  620, cy: -220 },
  { id: "apac",     label: "APAC Node",  cx:  620, cy:  260 },
  { id: "isolated", label: "Isolated",   cx: -620, cy:  260 },
];

type NodeSeed = [
  id: string,
  label: string,
  kind: EntityKind,
  risk: RiskKind,
  group: string,
  layer: 0 | 1 | 2 | 3,
  detail: string,
  vaultId?: string,
  sensitive?: boolean,
];

const NODE_SEEDS: NodeSeed[] = [
  // ── 01 身份与隐性关联 ─────────────────────────────────────────
  ["id-anchor", "Anchor Studio LLC", "identity", "ok", "Overseas A", 0, "US-DE · EIN 88-•••2041", "id-3", true],
  ["id-ray", "Ray Chen", "identity", "taint", "Overseas A", 0, "US-CA · 封禁风险源 · 3 平台拒绝", "id-1", true],
  ["id-kenji", "Kenji Sato", "identity", "ok", "APAC Node", 0, "JP-TYO · 隔离合规", "id-2", true],
  ["id-daily", "Daily Ops Persona", "identity", "ok", "Daily", 0, "内部日课主体 · 低敏", undefined, false],
  ["sh-recovery-email", "backup.ray@proton", "email", "shadow", "Overseas A", 0, "辅助恢复邮箱 · 跨 4 个账号复用", undefined, true],
  ["sh-recovery-phone", "US +1 805 ••• 8821", "phone", "shadow", "Overseas A", 0, "恢复手机 · 同时出现在 Daily 组", undefined, true],
  ["sh-ssh", "ssh-ed25519 SHA256:9f2c", "key", "shadow", "Daily", 0, "SSH 公钥指纹 · 跨组部署复用", undefined, false],
  ["sh-container", "Browser container B7", "container", "shadow", "Isolated", 0, "浏览器容器 · 与 Overseas A 共享会话", undefined, false],
  ["sh-alias", "ray.alt@icloud", "email", "shadow", "APAC Node", 0, "未纳管辅助邮箱 · 命中 2 条恢复链", undefined, true],

  // ── 02 金融 / 通讯 / 地址底座 ─────────────────────────────────
  ["c-brex", "Brex Corporate *1185", "card", "ok", "Overseas A", 1, "US-DE · 公司卡 · 30 日 12 次取用", "c-6", true],
  ["c-mercury", "Mercury Visa *4829", "card", "conflict", "Overseas A", 1, "US-CA · 跨组扣款硬冲突", "c-1", true],
  ["c-wise", "Wise Japan *9910", "card", "ok", "APAC Node", 1, "JP-TYO · 本地结算", "c-4", true],
  ["c-revolut", "Revolut *2210", "card", "taint", "Overseas A", 1, "US-CA · 关联封禁源 · 待轮换", undefined, true],
  ["c-amex", "Amex Business *3007", "card", "ok", "Daily", 1, "US-NY · 日课订阅专用", undefined, true],
  ["addr-dover", "Dover DE 19901", "address", "ok", "Overseas A", 1, "US-DE · 邮编校准吻合 · 2 账号复用", "ad-2", true],
  ["addr-oxnard", "Oxnard CA 93035", "address", "taint", "Overseas A", 1, "US-CA · 封禁源同址 · 风险传导", "ad-1", true],
  ["addr-tokyo", "Tokyo 150-0043", "address", "ok", "APAC Node", 1, "JP-TYO · 邮编校准吻合", "ad-3", true],
  ["ph-us", "US +1 302 ••• 0194", "phone", "ok", "Overseas A", 1, "US-DE · 主号 · 2 账号绑定", "ph-2", true],
  ["ph-ca", "US +1 805 ••• 8821", "phone", "conflict", "Overseas A", 1, "US-CA · 与恢复手机同号 · 跨组复用", "ph-1", true],
  ["ph-jp", "JP +81 90 ••• 2210", "phone", "ok", "APAC Node", 1, "JP-TYO · 本地号", "ph-3", true],
  ["em-ops", "ops@anchor.studio", "email", "ok", "Overseas A", 1, "主运营邮箱 · 3 账号绑定", "em-3", true],
  ["em-ray", "rayyy@gmail.com", "email", "taint", "Overseas A", 1, "个人邮箱 · 封禁源命中 5 次", "em-1", true],
  ["em-kenji", "jinnan@outlook.jp", "email", "ok", "APAC Node", 1, "APAC 运营邮箱 · 2 账号绑定", "em-2", true],
  ["em-daily", "daily@anchor.studio", "email", "ok", "Daily", 1, "日课邮箱 · 仅本组使用", undefined, true],
  ["em-recovery2", "recover@anchor.studio", "email", "shadow", "Daily", 1, "恢复邮箱 · 跨组映射至 Proton", undefined, true],

  // ── 03 平台账号 ───────────────────────────────────────────────
  ["acc-oracle-old", "Oracle · Old-US", "account", "taint", "Overseas A", 2, "US-CA · 封禁风险源 · 已停用", "a-4", false],
  ["acc-oracle-tokyo", "Oracle · Tokyo", "account", "ok", "APAC Node", 2, "JP-TYO · 隔离合规", "a-4", false],
  ["acc-openai", "OpenAI · Main", "account", "conflict", "Daily", 2, "US-CA · 跨组卡 *4829 扣款", "a-3", false],
  ["acc-aws", "AWS · us-east-1", "account", "ok", "Overseas A", 2, "US-CA · 16 项服务 · 高频", "a-2", false],
  ["acc-stripe", "Stripe · DE", "account", "ok", "Overseas A", 2, "US-DE · 活跃商户", "a-1", false],
  ["acc-github", "GitHub · ray", "account", "ok", "Daily", 2, "US · 2FA 已开启", "a-5", false],
  ["acc-cloudflare", "Cloudflare · anchor.studio", "account", "ok", "Overseas A", 2, "域名 DNS 根 · 5 个 zone", "a-6", false],
  ["acc-vercel", "Vercel · studio", "account", "ok", "Daily", 2, "US · 前端部署", undefined, false],
  ["acc-digitalocean", "DigitalOcean · SFO3", "account", "ok", "Overseas A", 2, "US-CA · 3 droplets", undefined, false],
  ["acc-namecheap", "Namecheap · domains", "account", "ok", "Overseas A", 2, "US · 11 个域名", undefined, false],
  ["acc-hetzner", "Hetzner · FSN1", "account", "ok", "APAC Node", 2, "DE · 备份节点", undefined, false],
  ["acc-notion", "Notion · Workspace", "account", "ok", "Daily", 2, "US · 团队空间", undefined, false],
  ["acc-linear", "Linear · Studio", "account", "ok", "Daily", 2, "US · 工程协作", undefined, false],
  ["acc-figma", "Figma · Org", "account", "ok", "Daily", 2, "US · 设计协作", undefined, false],
  ["acc-slack", "Slack · Anchor", "account", "ok", "Daily", 2, "US · 通讯", undefined, false],
  ["acc-google", "Google Workspace", "account", "ok", "Overseas A", 2, "US · 主身份邮箱", undefined, false],
  ["acc-microsoft", "Microsoft 365", "account", "ok", "Overseas A", 2, "US · 财务归档", undefined, false],
  ["acc-proton", "Proton Mail", "account", "shadow", "Overseas A", 2, "CH · 隐性恢复链终点", undefined, false],
  ["acc-wise", "Wise · Business", "account", "ok", "APAC Node", 2, "JP · 收款", undefined, false],
  ["acc-mercury", "Mercury · Checking", "account", "conflict", "Overseas A", 2, "US-CA · 跨组共用卡源", undefined, false],
  ["acc-brex", "Brex · Expense", "account", "ok", "Overseas A", 2, "US-DE · 报销", undefined, false],
  ["acc-wise-jp", "Wise Japan · acct", "account", "ok", "APAC Node", 2, "JP · 本地账户", undefined, false],
  ["acc-railway", "Railway · edge", "account", "ok", "APAC Node", 2, "US · 边缘服务", undefined, false],
  ["acc-neon", "Neon · pg-prod", "account", "ok", "APAC Node", 2, "US · Postgres", undefined, false],
  ["acc-resend", "Resend · mail", "account", "ok", "Daily", 2, "US · 事务邮件", undefined, false],

  // ── 04 代理 / IP 快照 / 容器 / 密钥 ───────────────────────────
  ["px-dover", "Delaware home 68.132.44.91", "proxy", "ok", "Overseas A", 3, "AS7922 · ISP 原生家宽 · 风险 4", "px-2", false],
  ["px-oxnard", "Oxnard residential 76.170.82.11", "proxy", "taint", "Overseas A", 3, "AS20001 · 风险 19 · 邮编偏差", "px-1", false],
  ["px-tokyo", "Tokyo home 103.144.22.19", "proxy", "ok", "APAC Node", 3, "AS17676 · 风险 11 · 邮编吻合", "px-3", false],
  ["px-fra", "Frankfurt VPS 49.12.88.4", "proxy", "ok", "Isolated", 3, "AS24940 · 独立隔离出口", undefined, false],
  ["net-76", "76.170.82.0/24", "ip", "taint", "Overseas A", 3, "子网级关联 · 3 个账号共用", undefined, false],
  ["net-103", "103.144.22.0/24", "ip", "ok", "APAC Node", 3, "子网级关联 · 仅 APAC 组", undefined, false],
  ["net-68", "68.132.44.0/24", "ip", "ok", "Overseas A", 3, "子网级关联 · 隔离合规", undefined, false],
  ["ctr-a", "Chrome container A1", "container", "ok", "Overseas A", 3, "指纹容器 · 绑定 2 账号", undefined, false],
  ["ctr-b", "Firefox container B7", "container", "shadow", "Isolated", 3, "跨组共享会话 · 隐性关联", undefined, false],
  ["ctr-c", "Safari profile C3", "container", "conflict", "Daily", 3, "Daily 账号误用 Overseas 容器", undefined, false],
  ["key-ssh-a", "SSH key · prod-ed25519", "key", "ok", "Daily", 3, "指纹 SHA256:4a1c · 仅 prod", undefined, false],
  ["key-ssh-b", "SSH key · legacy-rsa", "key", "shadow", "Overseas A", 3, "2048-bit RSA · 跨 3 台主机", undefined, false],
  ["key-api", "API vault · sk_live", "key", "ok", "Overseas A", 3, "Stripe 受限密钥 · 90 天未轮换", undefined, true],
  ["snap-ip1", "IP snapshot · 2026-11-18", "ip", "ok", "APAC Node", 3, "东京家宽 · 邮编校准吻合", undefined, false],
];

/** 把种子变成可物理模拟的节点（初始位置按分组黄金角散布）。 */
function seedNodes(): GraphNode[] {
  const groupIndex = new Map<string, number>();
  return NODE_SEEDS.map((seed) => {
    const [id, label, kind, risk, group, layer, detail, vaultId, sensitive] = seed;
    const idx = groupIndex.get(group) ?? 0;
    groupIndex.set(group, idx + 1);
    const g = GROUPS.find((x) => x.label === group) ?? GROUPS[0];
    const angle = idx * 2.399963229728653;
    const radius = 28 + Math.sqrt(idx) * 27;
    return {
      id, label, kind, risk, group, layer, detail,
      vaultId, sensitive,
      mass: (kind === "identity" ? 1.8 : kind === "account" ? 1.2 : 1) + (layer * 0.12),
      x: g.cx + Math.cos(angle) * radius,
      y: g.cy + Math.sin(angle) * radius,
      vx: 0,
      vy: 0,
    };
  });
}

/** 边关系（开发态 Mock；kind 承担四类透视滤镜的语义分流）。 */
function seedEdges(): GraphEdge[] {
  const e = (source: string, target: string, kind: EdgeKind, relation: string): GraphEdge => ({
    id: `${source}>${target}`,
    source, target, kind, relation,
  });
  const list: GraphEdge[] = [
    // 主体 → 金融 / 通讯 / 地址底座
    e("id-anchor", "c-brex", "ok", "owned card"),
    e("id-anchor", "addr-dover", "ok", "registered address"),
    e("id-anchor", "ph-us", "ok", "primary phone"),
    e("id-anchor", "em-ops", "ok", "primary email"),
    e("id-anchor", "acc-google", "ok", "workspace owner"),
    e("id-ray", "c-mercury", "taint", "owned card"),
    e("id-ray", "addr-oxnard", "taint", "registered address"),
    e("id-ray", "em-ray", "taint", "primary email"),
    e("id-ray", "ph-ca", "conflict", "shared phone"),
    e("id-kenji", "c-wise", "ok", "owned card"),
    e("id-kenji", "addr-tokyo", "ok", "registered address"),
    e("id-kenji", "em-kenji", "ok", "primary email"),
    e("id-kenji", "ph-jp", "ok", "primary phone"),
    e("id-daily", "c-amex", "ok", "owned card"),
    e("id-daily", "em-daily", "ok", "primary email"),

    // 卡 → 账号（扣款关系）
    e("c-brex", "acc-aws", "ok", "billing"),
    e("c-brex", "acc-stripe", "ok", "billing"),
    e("c-brex", "acc-cloudflare", "ok", "billing"),
    e("c-mercury", "acc-openai", "conflict", "cross-group billing"),
    e("c-mercury", "acc-mercury", "conflict", "billing"),
    e("c-mercury", "acc-aws", "ok", "legacy billing"),
    e("c-wise", "acc-wise", "ok", "billing"),
    e("c-wise", "acc-wise-jp", "ok", "billing"),
    e("c-wise", "acc-oracle-tokyo", "ok", "billing"),
    e("c-revolut", "acc-mercury", "ok", "legacy billing"),
    e("c-amex", "acc-openai", "ok", "billing"),
    e("c-amex", "acc-notion", "ok", "billing"),
    e("c-amex", "acc-linear", "ok", "billing"),
    e("c-amex", "acc-figma", "ok", "billing"),

    // 邮箱 → 账号（登录关系）
    e("em-ops", "acc-aws", "ok", "login"),
    e("em-ops", "acc-stripe", "ok", "login"),
    e("em-ops", "acc-cloudflare", "ok", "login"),
    e("em-ops", "acc-digitalocean", "ok", "login"),
    e("em-ops", "acc-namecheap", "ok", "login"),
    e("em-ops", "acc-microsoft", "ok", "login"),
    e("em-ray", "acc-oracle-old", "ok", "login"),
    e("em-ray", "acc-openai", "taint", "login"),
    e("em-ray", "acc-mercury", "ok", "login"),
    e("em-ray", "acc-proton", "shadow", "login"),
    e("em-kenji", "acc-oracle-tokyo", "ok", "login"),
    e("em-kenji", "acc-hetzner", "ok", "login"),
    e("em-kenji", "acc-railway", "ok", "login"),
    e("em-kenji", "acc-neon", "ok", "login"),
    e("em-daily", "acc-github", "ok", "login"),
    e("em-daily", "acc-vercel", "ok", "login"),
    e("em-daily", "acc-slack", "ok", "login"),
    e("em-daily", "acc-resend", "ok", "login"),

    // 地址 / 手机 / 子网 / 容器 / 密钥
    e("addr-dover", "acc-brex", "ok", "address proof"),
    e("addr-oxnard", "acc-oracle-old", "ok", "address proof"),
    e("addr-oxnard", "net-76", "taint", "same /24"),
    e("addr-tokyo", "acc-oracle-tokyo", "ok", "address proof"),
    e("ph-us", "acc-google", "ok", "2fa phone"),
    e("ph-ca", "acc-openai", "conflict", "2fa phone"),
    e("ph-jp", "acc-oracle-tokyo", "ok", "2fa phone"),
    e("px-dover", "acc-stripe", "ok", "egress"),
    e("px-dover", "acc-google", "ok", "egress"),
    e("px-oxnard", "acc-oracle-old", "ok", "egress"),
    e("px-oxnard", "net-76", "taint", "same /24"),
    e("px-oxnard", "acc-aws", "taint", "egress"),
    e("px-tokyo", "acc-oracle-tokyo", "ok", "egress"),
    e("px-tokyo", "net-103", "ok", "same /24"),
    e("px-tokyo", "snap-ip1", "ok", "snapshot"),
    e("px-fra", "acc-hetzner", "ok", "isolated egress"),
    e("net-68", "px-dover", "ok", "same /24"),
    e("net-76", "acc-aws", "taint", "subnet reuse"),
    e("ctr-a", "acc-stripe", "ok", "session container"),
    e("ctr-a", "acc-cloudflare", "ok", "session container"),
    e("ctr-b", "acc-notion", "shadow", "shared container"),
    e("ctr-b", "acc-figma", "shadow", "shared container"),
    e("ctr-c", "acc-openai", "conflict", "cross-group container"),
    e("key-ssh-a", "acc-github", "ok", "ssh key"),
    e("key-ssh-a", "acc-vercel", "ok", "ssh key"),
    e("key-ssh-b", "acc-digitalocean", "shadow", "ssh key"),
    e("key-ssh-b", "acc-hetzner", "shadow", "ssh key"),
    e("key-api", "acc-stripe", "ok", "restricted api key"),
    e("acc-proton", "em-recovery2", "shadow", "recovery mailbox"),
    e("acc-google", "em-recovery2", "shadow", "recovery mailbox"),
    e("acc-openai", "sh-recovery-email", "shadow", "recovery email"),
    e("acc-google", "sh-recovery-email", "shadow", "recovery email"),
    e("acc-openai", "sh-recovery-phone", "shadow", "recovery phone"),
    e("acc-google", "sh-recovery-phone", "shadow", "recovery phone"),
    e("acc-vercel", "sh-ssh", "shadow", "deploy key reuse"),
    e("acc-notion", "sh-container", "shadow", "shared browser container"),
    e("acc-oracle-tokyo", "sh-alias", "shadow", "recovery alias"),
    e("sh-alias", "acc-proton", "shadow", "alias chain"),
    e("sh-container", "ctr-b", "shadow", "same container"),

    // 风险传导链（朱红逐跳）
    e("acc-oracle-old", "c-revolut", "taint", "tainted billing"),
    e("c-revolut", "id-ray", "taint", "owned by banned source"),
    e("id-ray", "addr-oxnard", "taint", "address reuse"),
    e("addr-oxnard", "px-oxnard", "taint", "address ↔ egress"),
  ];
  const seen = new Set<string>();
  return list.filter((edge) => {
    if (seen.has(edge.id)) return false;
    seen.add(edge.id);
    return true;
  });
}

const nodes = seedNodes();
const edges = seedEdges();

// 质量 = 实体类型权重 + 0.35 × 连接度（规格书 §3.5）
for (const node of nodes) {
  const degree = edges.filter((e) => e.source === node.id || e.target === node.id).length;
  node.mass = Number((node.mass + 0.35 * degree).toFixed(2));
}

export { nodes as graphNodes, edges as graphEdges };

/** 四类透视滤镜：返回高亮子图与逐跳涟漪深度。 */
export function computeActiveSet(filter: GraphFilter): ActiveSet {
  const activeNodes = new Set<string>();
  const activeEdges = new Set<string>();
  const depth = new Map<string, number>();
  const roots: string[] = [];

  if (filter === "all") {
    for (const n of nodes) activeNodes.add(n.id);
    for (const e of edges) activeEdges.add(e.id);
    return { nodes: activeNodes, edges: activeEdges, depth, roots, desc: "all" };
  }

  if (filter === "taint") {
    // 从无入边的污染源出发，沿 taint 边逐跳扩散；不把普通边误判为传导。
    const taintIn = new Set<string>();
    for (const e of edges) if (e.kind === "taint") taintIn.add(e.target);
    for (const n of nodes) {
      if (n.risk === "taint" && !taintIn.has(n.id)) roots.push(n.id);
    }
    if (roots.length === 0) {
      for (const n of nodes) if (n.risk === "taint") roots.push(n.id);
    }
    const queue: Array<{ id: string; d: number }> = roots.map((id) => ({ id, d: 0 }));
    for (const r of roots) depth.set(r, 0);
    while (queue.length) {
      const { id, d } = queue.shift()!;
      activeNodes.add(id);
      for (const e of edges) {
        if (e.kind !== "taint") continue;
        const next = e.source === id ? e.target : e.target === id ? e.source : null;
        if (!next) continue;
        activeEdges.add(e.id);
        if (!depth.has(next)) {
          depth.set(next, d + 1);
          queue.push({ id: next, d: d + 1 });
        }
      }
    }
    // 传导链上的普通边（如账号扣款/登录）作为上下文保留，但不扩散风险。
    for (const e of edges) {
      if (activeNodes.has(e.source) && activeNodes.has(e.target) && e.kind !== "shadow") {
        activeEdges.add(e.id);
      }
    }
    return { nodes: activeNodes, edges: activeEdges, depth, roots, desc: "taint" };
  }

  if (filter === "shadow") {
    for (const e of edges) {
      if (e.kind !== "shadow") continue;
      activeEdges.add(e.id);
      activeNodes.add(e.source);
      activeNodes.add(e.target);
    }
    // 隐性关联节点本身（即使当前没有 shadow 边）也纳入，避免透视漏点。
    for (const n of nodes) if (n.risk === "shadow") activeNodes.add(n.id);
    return { nodes: activeNodes, edges: activeEdges, depth, roots, desc: "shadow" };
  }

  // conflict：跨隔离组硬冲突子图
  for (const e of edges) {
    if (e.kind !== "conflict") continue;
    activeEdges.add(e.id);
    activeNodes.add(e.source);
    activeNodes.add(e.target);
  }
  for (const n of nodes) if (n.risk === "conflict") activeNodes.add(n.id);
  return { nodes: activeNodes, edges: activeEdges, depth, roots, desc: "conflict" };
}

// ── 布局 ─────────────────────────────────────────────────────────

/**
 * 纯本机力导向 / Velocity Verlet 预计算。
 * 使用 Barnes-Hut 之外的 O(n²) 斥力即可支撑 200+ 节点；超过 1500 节点才需要 WebGL。
 */
export function computeForceLayout(
  source: GraphNode[],
  linkList: GraphEdge[],
  iterations = 320,
): Map<string, { x: number; y: number }> {
  const sim = source.map((n) => ({ ...n, vx: 0, vy: 0 }));
  const byId = new Map(sim.map((n) => [n.id, n]));
  const groupCenter = new Map(GROUPS.map((g) => [g.label, g]));
  const degree = new Map<string, number>();
  for (const e of linkList) {
    degree.set(e.source, (degree.get(e.source) ?? 0) + 1);
    degree.set(e.target, (degree.get(e.target) ?? 0) + 1);
  }

  const REPEL = 17000;
  const SPRING = 0.024;
  const REST = 122;
  const CENTER = 0.0012;
  const GROUP_GRAVITY = 0.0075;
  const DAMP = 0.82;

  for (let step = 0; step < iterations; step++) {
    const alpha = step < 40 ? 1 : Math.max(0.06, 1 - (step - 40) / iterations);
    for (const n of sim) { n.vx *= DAMP; n.vy *= DAMP; }

    // 节点间斥力 + 防止完全重叠
    for (let i = 0; i < sim.length; i++) {
      const a = sim[i];
      for (let j = i + 1; j < sim.length; j++) {
        const b = sim[j];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 1) { dx = (Math.random() - 0.5) * 2; dy = (Math.random() - 0.5) * 2; d2 = dx * dx + dy * dy + 0.01; }
        const d = Math.sqrt(d2);
        const force = (REPEL * alpha) / d2;
        const fx = (force * dx) / d;
        const fy = (force * dy) / d;
        a.vx += fx / a.mass;
        a.vy += fy / a.mass;
        b.vx -= fx / b.mass;
        b.vy -= fy / b.mass;
      }
    }

    // 边弹簧
    for (const e of linkList) {
      const a = byId.get(e.source);
      const b = byId.get(e.target);
      if (!a || !b) continue;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy) + 0.01;
      const rest = REST + Math.min(70, (degree.get(e.source) ?? 0) * 4 + (degree.get(e.target) ?? 0) * 4);
      const force = SPRING * (d - rest) * alpha;
      const fx = (force * dx) / d;
      const fy = (force * dy) / d;
      a.vx += fx / a.mass;
      a.vy += fy / a.mass;
      b.vx -= fx / b.mass;
      b.vy -= fy / b.mass;
    }

    // 分组引力 + 全局中心
    for (const n of sim) {
      const g = groupCenter.get(n.group);
      if (g) {
        n.vx += (g.cx - n.x) * GROUP_GRAVITY * alpha;
        n.vy += (g.cy - n.y) * GROUP_GRAVITY * alpha;
      }
      n.vx -= n.x * CENTER;
      n.vy -= n.y * CENTER;
      n.x += n.vx;
      n.y += n.vy;
    }
  }

  return new Map(sim.map((n) => [n.id, { x: n.x, y: n.y }]));
}

/** 分层拓扑：01 身份与隐性关联 → 02 底座 → 03 账号 → 04 代理/IP/密钥。 */
export function computeLayeredLayout(source: GraphNode[]): Map<string, { x: number; y: number }> {
  const out = new Map<string, { x: number; y: number }>();
  const layers = [0, 1, 2, 3].map((l) => source.filter((n) => n.layer === l));
  const COL = 300;
  const SUBCOL = 110;
  const ROW = 70;
  const PER_COL = 9;
  for (let li = 0; li < layers.length; li++) {
    const sorted = [...layers[li]].sort((a, b) => a.group.localeCompare(b.group) || a.label.localeCompare(b.label));
    const cols = Math.max(1, Math.ceil(sorted.length / PER_COL));
    const perCol = Math.max(1, Math.ceil(sorted.length / cols));
    sorted.forEach((n, i) => {
      const col = Math.floor(i / perCol);
      const row = i % perCol;
      const rowsInCol = Math.min(perCol, sorted.length - col * perCol);
      out.set(n.id, {
        x: (li - 1.5) * COL + (col - (cols - 1) / 2) * SUBCOL,
        y: (row - (rowsInCol - 1) / 2) * ROW,
      });
    });
  }
  return out;
}

/** 分组引力井：按隔离分组聚成四个引力井。 */
export function computeWellLayout(source: GraphNode[]): Map<string, { x: number; y: number }> {
  const out = new Map<string, { x: number; y: number }>();
  for (const group of GROUPS) {
    const list = source.filter((n) => n.group === group.label);
    list.forEach((n, i) => {
      const angle = -Math.PI / 2 + (i / Math.max(1, list.length)) * Math.PI * 2;
      const radius = 42 + Math.sqrt(list.length) * 26;
      out.set(n.id, {
        x: group.cx + Math.cos(angle) * radius,
        y: group.cy + Math.sin(angle) * radius,
      });
    });
  }
  return out;
}

/** 用于初始视角自动收束的包围盒。 */
export function boundsOf(source: GraphNode[]): { minX: number; minY: number; maxX: number; maxY: number } {
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const n of source) {
    if (n.x < minX) minX = n.x;
    if (n.y < minY) minY = n.y;
    if (n.x > maxX) maxX = n.x;
    if (n.y > maxY) maxY = n.y;
  }
  return { minX, minY, maxX, maxY };
}

// ── 四叉树命中索引（点击/悬停 O(log n)） ─────────────────────────

interface QuadItem { x: number; y: number; id: string; }

class QuadNode {
  items: QuadItem[] = [];
  children: QuadNode[] | null = null;
  constructor(
    readonly x: number,
    readonly y: number,
    readonly w: number,
    readonly h: number,
    private readonly cap = 6,
    private readonly depth = 0,
  ) {}

  insert(item: QuadItem): void {
    if (!this.contains(item.x, item.y)) return;
    if (this.children) {
      for (const child of this.children) {
        if (child.contains(item.x, item.y)) { child.insert(item); return; }
      }
      this.items.push(item);
      return;
    }
    this.items.push(item);
    if (this.items.length > this.cap && this.depth < 8) this.split();
  }

  private contains(x: number, y: number): boolean {
    return x >= this.x && x <= this.x + this.w && y >= this.y && y <= this.y + this.h;
  }

  private split(): void {
    const hw = this.w / 2;
    const hh = this.h / 2;
    this.children = [
      new QuadNode(this.x, this.y, hw, hh, this.cap, this.depth + 1),
      new QuadNode(this.x + hw, this.y, hw, hh, this.cap, this.depth + 1),
      new QuadNode(this.x, this.y + hh, hw, hh, this.cap, this.depth + 1),
      new QuadNode(this.x + hw, this.y + hh, hw, hh, this.cap, this.depth + 1),
    ];
    const old = this.items;
    this.items = [];
    for (const item of old) {
      for (const child of this.children) {
        if (child.contains(item.x, item.y)) { child.insert(item); break; }
      }
    }
  }

  query(x: number, y: number, r: number, out: string[]): void {
    if (x + r < this.x || x - r > this.x + this.w || y + r < this.y || y - r > this.y + this.h) return;
    for (const item of this.items) {
      const dx = item.x - x;
      const dy = item.y - y;
      if (dx * dx + dy * dy <= r * r) out.push(item.id);
    }
    if (this.children) for (const child of this.children) child.query(x, y, r, out);
  }
}

export class GraphHitIndex {
  private root: QuadNode | null = null;

  rebuild(source: GraphNode[]): void {
    if (source.length === 0) { this.root = null; return; }
    const b = boundsOf(source);
    const pad = 40;
    this.root = new QuadNode(b.minX - pad, b.minY - pad, b.maxX - b.minX + pad * 2, b.maxY - b.minY + pad * 2);
    for (const n of source) this.root.insert({ x: n.x, y: n.y, id: n.id });
  }

  hit(x: number, y: number, radius: number): string | null {
    if (!this.root) return null;
    const out: string[] = [];
    this.root.query(x, y, radius, out);
    return out[0] ?? null;
  }
}
