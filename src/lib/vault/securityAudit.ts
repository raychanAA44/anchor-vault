import type {
  SecurityAuditContext,
  SecurityAuditItem,
  SecurityAuditLevel,
  SecurityAuditReport,
  SecurityAuditRule,
  SecurityAuditSignal,
} from "../types";

import {
  evaluatePasswordStrength,
  weakPatternLabelEn,
  weakPatternLabelZh,
} from "./passwordStrength";

const auditRules = new Map<string, SecurityAuditRule>();

/** 横向拓展插槽：注册自定义安全体检规则（内置 4 条规则同样经由此接口挂载） */
export function registerAuditRule(rule: SecurityAuditRule): void {
  const id = String(rule.id ?? "").trim();
  if (!id || typeof rule.evaluate !== "function") return;
  auditRules.set(id, { ...rule, id });
}

export function unregisterAuditRule(id: string): boolean {
  return auditRules.delete(String(id ?? "").trim());
}

export function listRegisteredAuditRules(): string[] {
  return Array.from(auditRules.keys());
}

function weakPasswordVerdict(
  pwd: string,
  acc: { display_name?: string; login_identifier?: string; platform_name?: string },
  zh: boolean,
): { weak: boolean; detail: string } {
  const userInputs = [acc.display_name ?? "", acc.login_identifier ?? "", acc.platform_name ?? ""]
    .map((value) => value.trim())
    .filter((value) => value !== "");
  const analysis = evaluatePasswordStrength(pwd, userInputs);
  let classes = 0;
  if (/[a-z]/.test(pwd)) classes += 1;
  if (/[A-Z]/.test(pwd)) classes += 1;
  if (/[0-9]/.test(pwd)) classes += 1;
  if (/[^A-Za-z0-9]/.test(pwd)) classes += 1;
  const legacyWeak = pwd.length < 10 || classes < 3;
  const legacyPrefix = /^(password|123456|qwerty|admin|anchor)/i.test(pwd);
  const weak = analysis.is_weak || analysis.patterns.length > 0 || legacyWeak || legacyPrefix;
  if (!weak) return { weak: false, detail: "" };
  const zhReasons = analysis.patterns.map(weakPatternLabelZh);
  const enReasons = analysis.patterns.map(weakPatternLabelEn);
  if (legacyPrefix && zhReasons.length === 0) zhReasons.push("常见弱词前缀");
  if (legacyPrefix && enReasons.length === 0) enReasons.push("common weak-word prefix");
  if (zh) {
    const base = zhReasons.length > 0
      ? `检测到弱密码特征：${zhReasons.join("、")}`
      : "长度低于 10 位或字符类别少于 3 类";
    const suffix = legacyWeak && zhReasons.length > 0 ? "；且长度低于 10 位或字符类别少于 3 类" : "";
    return { weak: true, detail: `${base}${suffix}，建议使用平台合规强密码替换` };
  }
  const base = enReasons.length > 0
    ? `Weak password signals: ${enReasons.join(", ")}`
    : "Shorter than 10 chars or fewer than 3 character classes";
  const suffix = legacyWeak && enReasons.length > 0 ? "; also below 10 chars or fewer than 3 character classes" : "";
  return { weak: true, detail: `${base}${suffix}; rotate to a strong policy password` };
}

// 规则 1：弱密码检测
registerAuditRule({
  id: "weak-password",
  name: "Weak Password Check",
  evaluate(ctx: SecurityAuditContext): SecurityAuditItem[] {
    const zh = (ctx.lang ?? "zh") === "zh";
    const items: SecurityAuditItem[] = [];
    for (const acc of ctx.accounts) {
      const pwd = acc.password_value ?? "";
      if (!pwd) continue;
      const verdict = weakPasswordVerdict(pwd, acc, zh);
      if (verdict.weak) {
        items.push({
          id: `audit:weak:${acc.id}`,
          rule_id: "weak-password",
          severity: "high",
          title: zh ? `${acc.display_name} 密码强度不足` : `Weak password on ${acc.display_name}`,
          detail: verdict.detail,
          entity_id: acc.id,
          entity_name: acc.display_name,
          action_label: zh ? "去轮换" : "Rotate",
        });
      }
    }
    return items;
  },
});

// 规则 2：跨站密码复用检测（支持明文或 HMAC 指纹）
registerAuditRule({
  id: "reused-password",
  name: "Reused Password Check",
  evaluate(ctx: SecurityAuditContext): SecurityAuditItem[] {
    const zh = (ctx.lang ?? "zh") === "zh";
    const buckets = new Map<string, Array<{ id: string; name: string }>>();
    for (const acc of ctx.accounts) {
      const key = (acc.password_hmac ?? acc.password_value ?? "").trim();
      if (!key) continue;
      const list = buckets.get(key) ?? [];
      list.push({ id: acc.id, name: acc.display_name });
      buckets.set(key, list);
    }
    const items: SecurityAuditItem[] = [];
    let groupIdx = 0;
    for (const group of buckets.values()) {
      if (group.length < 2) continue;
      groupIdx += 1;
      const names = group.map((g) => g.name).join(" / ");
      items.push({
        id: `audit:reuse:${groupIdx}:${group[0].id}`,
        rule_id: "reused-password",
        severity: "high",
        title: zh
          ? `${group.length} 个账号复用相同密码`
          : `${group.length} accounts share the same password`,
        detail: zh
          ? `涉及：${names}，存在撞库连锁风险`
          : `Affected: ${names}; credential stuffing risk`,
        entity_id: group[0].id,
        entity_name: group[0].name,
        action_label: zh ? "逐项重置" : "Differentiate",
      });
    }
    return items;
  },
});

// 规则 3：临期 / 过期支付卡检测
registerAuditRule({
  id: "card-expiry",
  name: "Card Expiry Check",
  evaluate(ctx: SecurityAuditContext): SecurityAuditItem[] {
    const zh = (ctx.lang ?? "zh") === "zh";
    const now = ctx.now ?? new Date();
    const curYear = now.getFullYear();
    const curMonth = now.getMonth() + 1;
    const items: SecurityAuditItem[] = [];
    for (const card of ctx.cards) {
      const status = (card.status ?? "").toLowerCase();
      const hasExp = typeof card.exp_year === "number" && typeof card.exp_month === "number";
      const monthsLeft = hasExp
        ? (card.exp_year! - curYear) * 12 + (card.exp_month! - curMonth)
        : null;

      if (status === "expired" || (monthsLeft !== null && monthsLeft < 0)) {
        items.push({
          id: `audit:card-expired:${card.id}`,
          rule_id: "card-expiry",
          severity: "high",
          title: zh ? `${card.display_name} 已过期` : `${card.display_name} has expired`,
          detail: zh
            ? "绑定该卡的自动续费服务可能扣款失败，请及时换卡"
            : "Auto-renewing subscriptions on this card may fail; update payment method",
          entity_id: card.id,
          entity_name: card.display_name,
          action_label: zh ? "查看卡包" : "Inspect card",
        });
      } else if (status === "expiring" || (monthsLeft !== null && monthsLeft <= 2)) {
        items.push({
          id: `audit:card-expiring:${card.id}`,
          rule_id: "card-expiry",
          severity: "medium",
          title: zh ? `${card.display_name} 即将到期` : `${card.display_name} expiring soon`,
          detail: zh
            ? `有效期临近（${card.exp_year ?? "—"}/${String(card.exp_month ?? 0).padStart(2, "0")}），建议提前准备替补支付卡`
            : `Nearing expiry (${card.exp_year ?? "—"}/${String(card.exp_month ?? 0).padStart(2, "0")}); prepare a replacement card`,
          entity_id: card.id,
          entity_name: card.display_name,
          action_label: zh ? "检查续费" : "Check billing",
        });
      }
    }
    return items;
  },
});

// 规则 4：跨档案关联冲突检测
registerAuditRule({
  id: "cross-profile-conflict",
  name: "Cross-Profile Isolation Check",
  evaluate(ctx: SecurityAuditContext): SecurityAuditItem[] {
    const zh = (ctx.lang ?? "zh") === "zh";
    const items: SecurityAuditItem[] = [];
    for (const acc of ctx.accounts) {
      if (!acc.profile_id) continue;
      const payConflict =
        acc.linked_payment_profile_id && acc.linked_payment_profile_id !== acc.profile_id;
      const contactConflict =
        acc.linked_contact_profile_id && acc.linked_contact_profile_id !== acc.profile_id;
      if (payConflict || contactConflict) {
        items.push({
          id: `audit:cross-profile:${acc.id}`,
          rule_id: "cross-profile-conflict",
          severity: "medium",
          title: zh
            ? `${acc.display_name} 存在跨档案资产关联`
            : `${acc.display_name} links cross-profile assets`,
          detail: zh
            ? "当前账号混用了其他个人档案的支付方式或通讯方式，建议保持隔离边界"
            : "Links payment or contact assets belonging to a different profile; review isolation",
          entity_id: acc.id,
          entity_name: acc.display_name,
          action_label: zh ? "核对关联" : "Review links",
        });
      }
    }
    return items;
  },
});


// 规则 5：找回备援完整性检测（仅针对显式声明缺失恢复码的高价值账号触发，零假告警）
registerAuditRule({
  id: "recovery-backup",
  name: "Recovery Backup Readiness",
  evaluate(ctx: SecurityAuditContext): SecurityAuditItem[] {
    const zh = (ctx.lang ?? "zh") === "zh";
    const items: SecurityAuditItem[] = [];
    for (const acc of ctx.accounts) {
      const ext = acc as unknown as {
        backup_codes?: Array<{ used?: boolean }>;
        recovery_key_single?: string;
        mfa_policy?: string;
      };
      if (Array.isArray(ext.backup_codes) && ext.backup_codes.length > 0) {
        const remaining = ext.backup_codes.filter((c) => !c.used).length;
        if (remaining === 0 && !ext.recovery_key_single) {
          items.push({
            id: `audit:recovery-empty:${acc.id}`,
            rule_id: "recovery-backup",
            severity: "medium",
            title: zh ? `${acc.display_name} 恢复码已全部核销` : `${acc.display_name} backup codes exhausted`,
            detail: zh
              ? "一次性 2FA 恢复码余量为 0，建议前往平台重新生成并补录"
              : "Zero unused 2FA recovery codes left; regenerate and store new codes",
            entity_id: acc.id,
            entity_name: acc.display_name,
            action_label: zh ? "去补录" : "Refill",
          });
        }
      }
    }
    return items;
  },
});

// 规则 6：多因护盾检测（针对显式标记为高风险单因态的账号触发，零假告警）
registerAuditRule({
  id: "mfa-posture",
  name: "MFA Posture Check",
  evaluate(ctx: SecurityAuditContext): SecurityAuditItem[] {
    const zh = (ctx.lang ?? "zh") === "zh";
    const items: SecurityAuditItem[] = [];
    for (const acc of ctx.accounts) {
      const ext = acc as unknown as { mfa_disabled?: boolean };
      if (ext.mfa_disabled === true) {
        items.push({
          id: `audit:mfa-off:${acc.id}`,
          rule_id: "mfa-posture",
          severity: "medium",
          title: zh ? `${acc.display_name} 尚未启用多因验证` : `${acc.display_name} lacks MFA`,
          detail: zh
            ? "建议开启 TOTP 或 Passkey 通行密钥以阻断凭据泄露风险"
            : "Enable TOTP or Passkey to protect against credential compromise",
          entity_id: acc.id,
          entity_name: acc.display_name,
          action_label: zh ? "去加固" : "Harden",
        });
      }
    }
    return items;
  },
});

const SEVERITY_ORDER: Record<SecurityAuditItem["severity"], number> = {
  high: 0,
  medium: 1,
  low: 2,
};

const SEVERITY_PENALTY: Record<SecurityAuditItem["severity"], number> = {
  high: 18,
  medium: 8,
  low: 3,
};

/** 双态本地安全体检引擎：输出轻量 signal 信号条 + 完整 items[] 行动项 */
export function runSecurityAudit(ctx: SecurityAuditContext): SecurityAuditReport {
  const zh = (ctx.lang ?? "zh") === "zh";
  const items: SecurityAuditItem[] = [];
  const evaluated_rules: string[] = [];

  for (const rule of auditRules.values()) {
    evaluated_rules.push(rule.id);
    const found = rule.evaluate(ctx);
    if (Array.isArray(found) && found.length > 0) {
      items.push(...found);
    }
  }

  items.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  let penalty = 0;
  let highCount = 0;
  for (const item of items) {
    penalty += SEVERITY_PENALTY[item.severity];
    if (item.severity === "high") highCount += 1;
  }

  const score = Math.max(0, Math.min(100, 100 - penalty));
  const level: SecurityAuditLevel =
    highCount > 0 || score < 70 ? "critical" : items.length > 0 ? "attention" : "healthy";

  const signal: SecurityAuditSignal = {
    score,
    level,
    urgent_count: highCount > 0 ? highCount : items.length,
    top_issue_label:
      items.length > 0
        ? items[0].title
        : zh
          ? "本地金库安全状态良好"
          : "Local vault posture healthy",
  };

  return {
    signal,
    items,
    evaluated_rules,
    generated_at: (ctx.now ?? new Date()).toISOString(),
  };
}
