// Anchor Vault · 资产库非密检索索引（纯函数，零解密、零网络）。
// 中栏清单 <100ms 即时过滤：名称 / 账号 / 邮箱 / 卡尾号 / 地区 / 备注。

export interface SearchExtra {
  account?: string;
  email?: string;
  last4?: string;
  region?: string;
  remark?: string;
  cardTail?: string;
  phone?: string;
  zip?: string;
  holder?: string;
}

export function normHay(s: string | undefined | null): string {
  return (s ?? "").toString().trim().toLowerCase();
}

export function buildHaystack(
  displayName: string,
  typeLabel: string,
  region: string | undefined | null,
  extra: SearchExtra,
): string {
  const parts = [
    displayName,
    typeLabel,
    region ?? "",
    extra.account ?? "",
    extra.email ?? "",
    extra.last4 ?? "",
    extra.cardTail ?? "",
    extra.phone ?? "",
    extra.zip ?? "",
    extra.holder ?? "",
    extra.remark ?? "",
  ];
  return parts.map((p) => normHay(p)).filter(Boolean).join(" ");
}

export function matchesQuery(haystack: string, q: string): boolean {
  const query = normHay(q);
  if (!query) return true;
  const tokens = query.split(/\s+/).filter(Boolean);
  for (const tk of tokens) {
    if (!haystack.includes(tk)) return false;
  }
  return true;
}
