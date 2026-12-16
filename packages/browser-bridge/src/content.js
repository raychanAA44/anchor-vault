function collectProbe(nonce) {
  const inputs = Array.from(document.querySelectorAll("input"));
  let hasPassword = false;
  let hiddenTraps = 0;
  for (const el of inputs) {
    const type = (el.getAttribute("type") || "text").toLowerCase();
    const isSensitive =
      type === "password" ||
      type === "email" ||
      (el.name && (el.name.includes("pass") || el.name.includes("user")));
    if (type === "password") hasPassword = true;
    if (isSensitive) {
      const cs = window.getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      if (
        cs.display === "none" ||
        cs.visibility === "hidden" ||
        parseFloat(cs.opacity || "1") === 0 ||
        (rect.width === 0 && rect.height === 0)
      ) {
        hiddenTraps += 1;
      }
    }
  }
  return {
    url: window.location.href,
    is_top_frame: window.top === window.self,
    has_password_field: hasPassword,
    hidden_trap_fields: hiddenTraps,
    page_nonce: nonce || crypto.randomUUID(),
    captured_at_ms: Date.now(),
  };
}

function injectCredentials(username, password) {
  const setVal = (el, val) => {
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
  const visible = (el) => {
    const cs = window.getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    return cs.display !== "none" && cs.visibility !== "hidden" && parseFloat(cs.opacity || "1") > 0 && rect.width > 0;
  };
  const pwInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(visible);
  const userInputs = Array.from(
    document.querySelectorAll('input[type="email"], input[type="text"], input[name*="user"], input[name*="login"], input[autocomplete="username"]'),
  ).filter(visible);
  const filledUser = username && userInputs.length > 0 ? setVal(userInputs[0], username) : false;
  const filledPass = password && pwInputs.length > 0 ? setVal(pwInputs[0], password) : false;
  return { filledUser, filledPass };
}

if (window.top === window.self && document.querySelector('input[type="password"]')) {
  chrome.runtime.sendMessage({ type: "bridge:content_probe", probe: collectProbe() });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || typeof msg.type !== "string") return false;
  if (msg.type === "bridge:collect_probe") {
    sendResponse(collectProbe(msg.nonce));
    return false;
  }
  if (msg.type === "bridge:inject_fill") {
    const res = injectCredentials(msg.username || "", msg.password || "");
    msg.username = "";
    msg.password = "";
    sendResponse(res);
    return false;
  }
  return false;
});
