import {
  NATIVE_HOST_NAME,
  buildPageProbeRequest,
  buildPingRequest,
  buildPollAutofillRequest,
  buildQueryDomainRequest,
  buildRequestFillRequest,
  buildStatusProbeRequest,
  buildWakeDesktopRequest,
  encodeNativeFrame,
  extractDomainInfo,
  validateRequest,
  validateResponse,
} from "./protocol.js";

function sendNative(payload) {
  const check = validateRequest(payload);
  if (!check.valid) {
    return Promise.resolve({
      ok: false,
      error: { code: "invalid_argument", message: `Invalid request: ${check.reason}` },
    });
  }
  try {
    encodeNativeFrame(payload);
  } catch (err) {
    return Promise.resolve({
      ok: false,
      error: { code: "validation_failed", message: String(err.message || err) },
    });
  }

  return new Promise((resolve) => {
    chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, payload, (response) => {
      const runtimeErr = chrome.runtime.lastError;
      if (runtimeErr) {
        resolve({
          ok: false,
          error: {
            code: "storage",
            message: runtimeErr.message || "Native host unavailable",
          },
        });
        return;
      }
      const resCheck = validateResponse(response);
      if (!resCheck.valid) {
        resolve({
          ok: false,
          error: { code: "validation_failed", message: `Malformed host response: ${resCheck.reason}` },
        });
        return;
      }
      resolve(response);
    });
  });
}

function injectCredentialsInPage(username, password) {
  const setReactInput = (el, val) => {
    if (!el || typeof val !== "string") return false;
    const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
    if (proto && proto.set) {
      proto.set.call(el, val);
    } else {
      el.value = val;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  };
  const isVisible = (el) => {
    const cs = window.getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    return cs.display !== "none" && cs.visibility !== "hidden" && parseFloat(cs.opacity || "1") > 0 && rect.width > 0;
  };
  const pwInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(isVisible);
  const userInputs = Array.from(
    document.querySelectorAll('input[type="email"], input[type="text"], input[name*="user"], input[name*="login"], input[autocomplete="username"]'),
  ).filter(isVisible);

  let filledUser = false;
  let filledPass = false;
  if (username && userInputs.length > 0) {
    filledUser = setReactInput(userInputs[0], username);
  }
  if (password && pwInputs.length > 0) {
    filledPass = setReactInput(pwInputs[0], password);
  }
  return { filledUser, filledPass };
}

async function probeAndQueryActiveTab() {
  const probeResp = await sendNative(buildStatusProbeRequest());
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const activeTab = tabs?.[0];
  const activeUrl = activeTab?.url || "";
  const info = extractDomainInfo(activeUrl);

  if (!probeResp.ok) {
    return {
      ok: false,
      status: "desktop_offline",
      domain: info?.host || null,
      etld1: info?.etld1 || null,
      error: probeResp.error,
    };
  }
  if (probeResp.status !== "ready") {
    return {
      ok: true,
      status: probeResp.status,
      locked: probeResp.locked,
      masking_mode: probeResp.masking_mode,
      message: probeResp.message,
      domain: info?.host || null,
      etld1: info?.etld1 || null,
      items: [],
    };
  }
  if (!info) {
    return {
      ok: true,
      status: "ready",
      domain: null,
      items: [],
      unsupported_tab: true,
    };
  }

  if (activeTab?.id) {
    await pushActiveTabProbe(activeTab);
  }

  const queryResp = await sendNative(buildQueryDomainRequest(info.host));
  return { ...queryResp, status: "ready", domain: info.host, etld1: info.etld1 };
}

async function executeExplicitFill(entityId, domain) {
  const res = await sendNative(buildRequestFillRequest(entityId, domain));
  if (!res.ok || !res.fill) return res;

  let injected = false;
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const activeTab = tabs?.[0];
  if (activeTab?.id && chrome.scripting?.executeScript) {
    try {
      const [execRes] = await chrome.scripting.executeScript({
        target: { tabId: activeTab.id },
        func: injectCredentialsInPage,
        args: [res.fill.username || "", res.fill.password || ""],
      });
      injected = Boolean(execRes?.result?.filledPass || execRes?.result?.filledUser);
    } catch {
      injected = false;
    }
  }
  return {
    ok: true,
    op: "request_fill",
    injected,
    fill: {
      entity_id: res.fill.entity_id,
      domain: res.fill.domain,
      totp_code: res.fill.totp_code || null,
    },
  };
}

let pollTimer = null;
let pollBusy = false;

async function pushActiveTabProbe(tab) {
  const activeTab = tab || (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))?.[0];
  if (!activeTab?.id || !extractDomainInfo(activeTab.url || "")) return;
  try {
    const probe = await chrome.tabs.sendMessage(activeTab.id, {
      type: "bridge:collect_probe",
      nonce: crypto.randomUUID(),
    });
    if (probe && probe.url) {
      await sendNative(buildPageProbeRequest(probe));
    }
  } catch {
    // Ignore restricted pages where content script is not loaded
  }
}

async function pollActiveTabAutofill() {
  if (pollBusy) return;
  pollBusy = true;
  try {
    const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const activeTab = tabs?.[0];
    const info = extractDomainInfo(activeTab?.url || "");
    if (!activeTab?.id || !info) return;

    const resp = await sendNative(buildPollAutofillRequest(info.host));
    if (resp.ok && resp.autofill) {
      let u = resp.autofill.username || "";
      let p = resp.autofill.password || "";
      try {
        await chrome.tabs.sendMessage(activeTab.id, {
          type: "bridge:inject_fill",
          username: u,
          password: p,
        });
      } catch {
        if (chrome.scripting?.executeScript) {
          await chrome.scripting.executeScript({
            target: { tabId: activeTab.id },
            func: injectCredentialsInPage,
            args: [u, p],
          });
        }
      } finally {
        u = "";
        p = "";
        resp.autofill.username = "";
        resp.autofill.password = "";
      }
    }
  } catch {
    // Ignore transient errors
  } finally {
    pollBusy = false;
  }
}

function ensureAutoPoll() {
  if (!pollTimer) {
    pollTimer = setInterval(pollActiveTabAutofill, 750);
  }
}

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  ensureAutoPoll();
  try {
    const tab = await chrome.tabs.get(tabId);
    await pushActiveTabProbe(tab);
  } catch {
    // ignore
  }
});

chrome.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab?.active) {
    ensureAutoPoll();
    pushActiveTabProbe(tab);
  }
});

ensureAutoPoll();

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message.type !== "string") return false;
  ensureAutoPoll();

  if (message.type === "bridge:content_probe" && message.probe) {
    sendNative(buildPageProbeRequest(message.probe)).then(sendResponse);
    return true;
  }

  if (message.type === "bridge:ping") {
    sendNative(buildPingRequest()).then(sendResponse);
    return true;
  }
  if (message.type === "bridge:status_probe") {
    sendNative(buildStatusProbeRequest()).then(sendResponse);
    return true;
  }
  if (message.type === "bridge:wake_desktop") {
    sendNative(buildWakeDesktopRequest(message.reason || "browser_popup")).then(sendResponse);
    return true;
  }
  if (message.type === "bridge:query_active_tab") {
    probeAndQueryActiveTab().then(sendResponse);
    return true;
  }
  if (message.type === "bridge:poll_autofill") {
    sendNative(buildPollAutofillRequest(message.domain)).then(async (resp) => {
      if (resp.ok && resp.autofill && chrome.scripting?.executeScript) {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const tabId = tabs?.[0]?.id;
        if (tabId) {
          try {
            await chrome.scripting.executeScript({
              target: { tabId },
              func: injectCredentialsInPage,
              args: [resp.autofill.username || "", resp.autofill.password || ""],
            });
          } catch {
            // ignore
          }
        }
      }
      sendResponse(resp);
    });
    return true;
  }
  if (message.type === "bridge:request_fill") {
    executeExplicitFill(message.entityId, message.domain).then(sendResponse);
    return true;
  }
  sendResponse({
    ok: false,
    error: { code: "forbidden", message: "Unsupported bridge action" },
  });
  return false;
});
