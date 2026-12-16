const statusBadge = document.getElementById("statusBadge");
const domainRow = document.getElementById("domainRow");
const bannerEl = document.getElementById("banner");
const wakeWrap = document.getElementById("wakeWrap");
const wakeBtn = document.getElementById("wakeBtn");
const listEl = document.getElementById("list");

let activeDomain = null;

function setBanner(kind, text) {
  bannerEl.className = kind ? `banner show ${kind}` : "banner";
  bannerEl.textContent = text || "";
}

function setWakeVisible(visible, label) {
  wakeWrap.className = visible ? "wake-wrap show" : "wake-wrap";
  if (label) wakeBtn.textContent = label;
}

function sendRuntime(message) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (resp) => {
      if (chrome.runtime.lastError) {
        resolve({
          ok: false,
          error: { code: "storage", message: chrome.runtime.lastError.message },
        });
        return;
      }
      resolve(resp || { ok: false, error: { code: "storage", message: "Empty response" } });
    });
  });
}

function formatHostError(error) {
  if (!error) return "桌面桥接未响应，请确认已完成一键注册";
  if (error.code === "crypto_locked") {
    return "金库已锁定：请点击下方按钮唤醒桌面端并解锁。";
  }
  if (error.code === "validation_failed" && String(error.detail || "").includes("PRIVACY_MASK")) {
    return "公共防窥模式已开启：已屏蔽明文与快捷填充。";
  }
  return error.message || error.code || "请求被安全策略拦截";
}

function renderItems(items, fullMask, unsupportedTab) {
  listEl.textContent = "";
  if (unsupportedTab) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "当前标签页非受支持的网页域名";
    listEl.appendChild(empty);
    return;
  }
  if (!items || items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "当前域名未匹配到受管账号";
    listEl.appendChild(empty);
    return;
  }

  for (const item of items) {
    const row = document.createElement("div");
    row.className = "item";

    const meta = document.createElement("div");
    meta.className = "meta";

    const title = document.createElement("div");
    title.className = "title";
    title.textContent = item.title || item.alias_l0 || item.entity_id;
    if (item.has_totp) {
      const pill = document.createElement("span");
      pill.className = "totp-pill";
      pill.textContent = "TOTP";
      title.appendChild(pill);
    }

    const sub = document.createElement("div");
    sub.className = "sub";
    sub.textContent = [item.username_display, item.alias_l0].filter(Boolean).join(" · ") || item.domain;

    meta.appendChild(title);
    meta.appendChild(sub);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "fill-btn";
    btn.textContent = "单次填充";
    btn.disabled = Boolean(fullMask);
    btn.addEventListener("click", () => handleExplicitFill(item.entity_id, btn));

    row.appendChild(meta);
    row.appendChild(btn);
    listEl.appendChild(row);
  }
}

async function handleExplicitFill(entityId, btn) {
  if (!activeDomain) return;
  btn.disabled = true;
  setBanner("", "");
  const res = await sendRuntime({
    type: "bridge:request_fill",
    entityId,
    domain: activeDomain,
  });
  btn.disabled = false;

  if (!res.ok) {
    setBanner("err", formatHostError(res.error));
    return;
  }
  const totpNote = res.fill?.totp_code ? ` · 6位动态码 ${res.fill.totp_code}` : "";
  const injectNote = res.injected ? "已注入当前页面表单" : "已获批单次填充凭据";
  setBanner("ok", `${injectNote}（${res.fill?.domain || activeDomain}）${totpNote}`);
}

wakeBtn.addEventListener("click", async () => {
  wakeBtn.disabled = true;
  const res = await sendRuntime({ type: "bridge:wake_desktop", reason: "extension_popup" });
  wakeBtn.disabled = false;
  if (res.ok) {
    setBanner("ok", res.message || "已唤醒 Anchor Vault 桌面端，解锁后请重新打开扩展");
  } else {
    setBanner("err", formatHostError(res.error));
  }
});

async function bootstrap() {
  const res = await sendRuntime({ type: "bridge:query_active_tab" });
  activeDomain = res.domain || null;
  domainRow.textContent = activeDomain ? `Domain: ${activeDomain}` : "Domain: (unsupported tab)";

  if (!res.ok || res.status === "desktop_offline") {
    statusBadge.textContent = "OFFLINE";
    setBanner("err", res.message || formatHostError(res.error));
    setWakeVisible(true, "启动 Anchor Vault 桌面端");
    renderItems([], true, false);
    return;
  }
  if (res.status === "vault_locked") {
    statusBadge.textContent = "LOCKED";
    setBanner("err", res.message || "金库已锁定，请唤醒桌面端解锁");
    setWakeVisible(true, "唤醒桌面端并解锁");
    renderItems([], true, false);
    return;
  }
  if (res.status === "privacy_mask_full" || res.masking_mode === "full") {
    statusBadge.textContent = "FULL MASK";
    setWakeVisible(true, "前往桌面端解除防窥");
    setBanner("err", "公共防窥模式已开启：已屏蔽明文与快捷填充。");
    renderItems(res.items || [], true, Boolean(res.unsupported_tab));
    return;
  }

  statusBadge.textContent = "READY";
  setWakeVisible(false);
  setBanner("", "");
  renderItems(res.items || [], false, Boolean(res.unsupported_tab));
}

bootstrap();
