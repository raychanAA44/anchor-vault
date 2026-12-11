import {
  NATIVE_HOST_NAME,
  buildPingRequest,
  buildQueryDomainRequest,
  buildRequestFillRequest,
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
  // 本地 64 KiB 帧上限预检（与 Rust 侧 100% 同构）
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

async function queryActiveTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const activeUrl = tabs?.[0]?.url || "";
  const info = extractDomainInfo(activeUrl);
  if (!info) {
    return {
      ok: false,
      domain: null,
      error: { code: "validation_failed", message: "Current tab is not an HTTP(S) domain" },
    };
  }
  const response = await sendNative(buildQueryDomainRequest(info.host));
  return { ...response, domain: info.host, etld1: info.etld1 };
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }
  if (message.type === "bridge:ping") {
    sendNative(buildPingRequest()).then(sendResponse);
    return true;
  }
  if (message.type === "bridge:query_active_tab") {
    queryActiveTab().then(sendResponse);
    return true;
  }
  if (message.type === "bridge:request_fill") {
    let req;
    try {
      req = buildRequestFillRequest(message.entityId, message.domain);
    } catch (err) {
      sendResponse({
        ok: false,
        error: { code: "invalid_argument", message: String(err.message || err) },
      });
      return false;
    }
    sendNative(req).then(sendResponse);
    return true;
  }
  sendResponse({
    ok: false,
    error: { code: "forbidden", message: "Unsupported bridge action" },
  });
  return false;
});
