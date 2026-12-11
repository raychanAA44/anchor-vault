const statusBadge = document.getElementById("statusBadge");
const domainRow = document.getElementById("domainRow");
const bannerEl = document.getElementById("banner");
const listEl = document.getElementById("list");

let activeDomain = null;
let transientFill = null;

function setBanner(kind, text) {
  bannerEl.className = kind ? `banner show ${kind}` : "banner";
  bannerEl.textContent = text || "";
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
  if (!error) return "未知宿主错误";
  if (error.code === "crypto_locked") {
    return "金库已锁定：请先在 Anchor Vault 桌面端解锁后再试。";
  }
  if (
    error.code === "validation_failed" &&
    typeof error.detail === "string" &&
    error.detail.includes("PRIVACY_MASK_BLOCKED")
  ) {
    return "全防窥模式已开启（PRIVACY_MASK_BLOCKED）：已阻断单次填充。";
  }
  return error.message || error.code || "宿主拒绝请求";
}

function renderItems(items, fullMask) {
  listEl.textContent = "";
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
  transientFill = res.fill || null;
  setBanner("ok", `已获批单次填充凭据（${res.fill?.domain || activeDomain}），未写入扩展存储。`);
  // 瞬态展示后立即释放引用
  transientFill = null;
}

async function bootstrap() {
  const res = await sendRuntime({ type: "bridge:query_active_tab" });
  activeDomain = res.domain || null;
  domainRow.textContent = activeDomain ? `Domain: ${activeDomain}` : "Domain: (unsupported tab)";

  if (!res.ok) {
    statusBadge.textContent = res.error?.code === "crypto_locked" ? "LOCKED" : "BLOCKED";
    setBanner("err", formatHostError(res.error));
    renderItems([], true);
    return;
  }

  const fullMask = res.masking_mode === "full";
  statusBadge.textContent = fullMask ? "FULL MASK" : "READY";
  if (fullMask) {
    setBanner("err", "全防窥模式已开启（PRIVACY_MASK_BLOCKED）：仅允许查看摘要，禁止填充。");
  } else {
    setBanner("", "");
  }
  renderItems(res.items || [], fullMask);
}

window.addEventListener("unload", () => {
  transientFill = null;
});

bootstrap();
