"use strict";

/*
 * Concurrency limit management UI for the cliproxyapi-concurrency-limit CPA plugin.
 *
 * Security invariants:
 * - Only a verified, opt-in management login may be stored in this plugin/prefix namespace.
 * - The management key is only ever sent in the Authorization header.
 * - All endpoints are derived relative to the current location so an upstream proxy prefix works.
 * - The page never renders server-provided HTML: all text is assigned via textContent.
 */

var PLUGIN_ID = "cliproxyapi-concurrency-limit";
var REFRESH_INTERVAL_MS = 5000;
var MAX_CELL_LENGTH = 200;
var CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f]/g;

/* ---------------------------------------------------------------- pure helpers */

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toCellText(value) {
  if (typeof value !== "string") {
    return "";
  }
  var cleaned = value.replace(CONTROL_CHARS_RE, "");
  if (cleaned.length > MAX_CELL_LENGTH) {
    cleaned = cleaned.slice(0, MAX_CELL_LENGTH);
  }
  return cleaned;
}

function toNonNegativeInt(value) {
  var n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n) || n < 0) {
    return 0;
  }
  return Math.floor(n);
}

// Derive management endpoints from the page location, keeping any proxy prefix.
function deriveEndpoints(locationLike) {
  var pathname = locationLike && typeof locationLike.pathname === "string" ? locationLike.pathname : "";
  var marker = "/v0/resource/plugins/" + PLUGIN_ID + "/";
  var index = pathname.indexOf(marker);
  var prefix = index >= 0 ? pathname.slice(0, index) : "";
  return {
    prefix: prefix,
    usageUrl: prefix + "/v0/management/plugins/" + PLUGIN_ID + "/usage",
    configUrl: prefix + "/v0/management/plugins/" + PLUGIN_ID + "/config"
  };
}

// Plaintext HTTP is only tolerated on loopback; everything else needs HTTPS.
function isSecureUiContext(locationLike) {
  var protocol = locationLike && typeof locationLike.protocol === "string" ? locationLike.protocol : "";
  var hostname = String((locationLike && locationLike.hostname) || "").toLowerCase();
  if (protocol === "https:") {
    return true;
  }
  if (protocol !== "http:") {
    return false;
  }
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "::1";
}

// Parse one limit input field. Empty means inherit (for provider/auth levels)
// or zero (for the default level). Anything other than a non-negative integer
// is rejected.
function parseLimitInput(raw, allowEmpty) {
  var text = raw === undefined || raw === null ? "" : String(raw).trim();
  if (text === "") {
    return allowEmpty ? { ok: true, empty: true, value: 0 } : { ok: true, empty: false, value: 0 };
  }
  if (!/^[0-9]+$/.test(text)) {
    return { ok: false, empty: false, value: 0 };
  }
  var value = Number(text);
  if (!Number.isSafeInteger(value) || value < 0) {
    return { ok: false, empty: false, value: 0 };
  }
  return { ok: true, empty: false, value: value };
}

// Validate one {admission, sticky} pair. admission==0 with sticky>0 is refused.
function limitsValid(admission, sticky) {
  return !(admission === 0 && sticky > 0);
}

// Format the in-use/limit text for one credential row.
function formatUsage(effective, inUse) {
  var lim = isPlainObject(effective) ? effective : {};
  var used = isPlainObject(inUse) ? inUse : {};
  var admission = toNonNegativeInt(lim.admission);
  var sticky = toNonNegativeInt(lim.sticky);
  var usedAdmission = toNonNegativeInt(used.admission);
  var usedSticky = toNonNegativeInt(used.sticky);
  if (admission === 0 && sticky === 0) {
    return "不限";
  }
  var parts = [];
  if (sticky > 0) {
    parts.push("准入 " + usedAdmission + "/" + admission);
    parts.push("粘性 " + usedSticky + "/" + sticky);
    return parts.join("　");
  }
  return "准入 " + usedAdmission + "/" + admission;
}

// Format the level that supplied the effective limits.
function formatLevel(level) {
  switch (level) {
    case "auth":
      return "凭据覆盖";
    case "provider":
      return "提供商";
    case "default":
      return "默认";
    case "unlimited":
      return "不限";
    default:
      return "";
  }
}

// Normalize the usage payload into display rows and drafts.
function normalizeUsagePayload(payload) {
  var empty = {
    ok: false,
    auths: [],
    groups: [],
    stale: [],
    listOk: true,
    config: { default: { admission: 0, sticky: 0 }, providers: {}, auths: {} }
  };
  if (!isPlainObject(payload)) {
    return empty;
  }
  var config = normalizeConfig(payload.config);
  var auths = [];
  if (Array.isArray(payload.auths)) {
    for (var i = 0; i < payload.auths.length; i++) {
      var entry = payload.auths[i];
      if (!isPlainObject(entry)) continue;
      var id = typeof entry.id === "string" ? entry.id : "";
      if (!id) continue;
      var effective = normalizeLimits(entry.effective);
      var inUse = normalizeLimits(entry.in_use);
      auths.push({
        id: id,
        label: toCellText(entry.label) || toCellText(id),
        provider: toCellText(entry.provider),
        effective: effective,
        inUse: inUse,
        level: typeof entry.level === "string" ? entry.level : "",
        configured: entry.configured === true,
        usageText: formatUsage(effective, inUse)
      });
    }
  }
  var groups = [];
  if (Array.isArray(payload.groups)) {
    for (var g = 0; g < payload.groups.length; g++) {
      var group = payload.groups[g];
      if (!isPlainObject(group)) continue;
      var provider = toCellText(group.provider);
      if (!provider) continue;
      var members = auths.filter(function (row) { return row.provider === provider; });
      groups.push({ provider: provider, auths: members });
    }
  }
  var stale = [];
  if (Array.isArray(payload.stale_auth_ids)) {
    for (var s = 0; s < payload.stale_auth_ids.length; s++) {
      var raw = payload.stale_auth_ids[s];
      if (typeof raw === "string" && raw.trim()) {
        stale.push(raw.trim());
      }
    }
  }
  return { ok: true, auths: auths, groups: groups, stale: stale, listOk: payload.auth_list_ok !== false, config: config };
}

function normalizeLimits(raw) {
  if (!isPlainObject(raw)) {
    return { admission: 0, sticky: 0 };
  }
  return {
    admission: toNonNegativeInt(raw.admission),
    sticky: toNonNegativeInt(raw.sticky)
  };
}

function normalizeConfig(raw) {
  var config = {
    default: { admission: 0, sticky: 0 },
    providers: {},
    auths: {}
  };
  if (!isPlainObject(raw)) {
    return config;
  }
  if (isPlainObject(raw.default)) {
    config.default = normalizeLimits(raw.default);
  }
  ["providers", "auths"].forEach(function (key) {
    if (!isPlainObject(raw[key])) return;
    Object.keys(raw[key]).forEach(function (id) {
      if (typeof id !== "string" || !id.trim()) return;
      config[key][id] = normalizeLimits(raw[key][id]);
    });
  });
  return config;
}

// Build the editable draft from a normalized config.
function cloneConfigDraft(config) {
  var draft = {
    default: { admission: "", sticky: "" },
    providers: {},
    auths: {}
  };
  var src = isPlainObject(config) ? config : {};
  var def = isPlainObject(src.default) ? src.default : { admission: 0, sticky: 0 };
  draft.default.admission = String(toNonNegativeInt(def.admission));
  draft.default.sticky = String(toNonNegativeInt(def.sticky));
  ["providers", "auths"].forEach(function (key) {
    var bucket = isPlainObject(src[key]) ? src[key] : {};
    Object.keys(bucket).forEach(function (id) {
      draft[key][id] = limitsToDraft(bucket[id]);
    });
  });
  return draft;
}

function limitsToDraft(lim) {
  // An existing entry with admission 0 is an explicit "unlimited" override and
  // must stay distinct from an empty field, which means inherit.
  var admission = lim ? String(toNonNegativeInt(lim.admission)) : "";
  var sticky = lim && lim.sticky ? String(toNonNegativeInt(lim.sticky)) : "";
  return { admission: admission, sticky: sticky };
}

// Validate and convert one draft into the PATCH body. Returns {ok, payload, error}.
function buildConfigPatch(draft) {
  if (!isPlainObject(draft)) {
    return { ok: false, payload: null, error: "草稿无效。" };
  }
  var defAdmission = parseLimitInput(draft.default && draft.default.admission, false);
  var defSticky = parseLimitInput(draft.default && draft.default.sticky, false);
  if (!defAdmission.ok || !defSticky.ok) {
    return { ok: false, payload: null, error: "默认上限必须是非负整数。" };
  }
  if (!limitsValid(defAdmission.value, defSticky.value)) {
    return { ok: false, payload: null, error: "默认上限：准入并发为 0 时不能设置粘性并发。" };
  }
  var payload = {
    default: { admission: defAdmission.value, sticky: defSticky.value },
    providers: {},
    auths: {}
  };
  var levels = ["providers", "auths"];
  for (var i = 0; i < levels.length; i++) {
    var key = levels[i];
    var bucket = isPlainObject(draft[key]) ? draft[key] : {};
    var ids = Object.keys(bucket);
    for (var j = 0; j < ids.length; j++) {
      var id = ids[j];
      var entry = isPlainObject(bucket[id]) ? bucket[id] : {};
      var admission = parseLimitInput(entry.admission, true);
      var sticky = parseLimitInput(entry.sticky, true);
      if (!admission.ok || !sticky.ok) {
        return { ok: false, payload: null, error: "并发上限必须是非负整数或留空继承。" };
      }
      if (admission.empty && sticky.value === 0) {
        continue;
      }
      var admissionValue = admission.empty ? 0 : admission.value;
      var stickyValue = sticky.empty ? 0 : sticky.value;
      if (!limitsValid(admissionValue, stickyValue)) {
        return { ok: false, payload: null, error: "准入并发为 0 时不能设置粘性并发。" };
      }
      payload[key][id] = { admission: admissionValue, sticky: stickyValue };
    }
  }
  return { ok: true, payload: payload, error: "" };
}

// Canonical string form for dirty comparison.
function draftSignature(draft) {
  var built = buildConfigPatch(draft);
  if (!built.ok) {
    return null;
  }
  return JSON.stringify(canonicalPatch(built.payload));
}

function canonicalPatch(payload) {
  function sorted(bucket) {
    var out = {};
    Object.keys(bucket || {}).sort().forEach(function (id) {
      out[id] = { admission: bucket[id].admission, sticky: bucket[id].sticky };
    });
    return out;
  }
  return {
    default: { admission: payload.default.admission, sticky: payload.default.sticky },
    providers: sorted(payload.providers),
    auths: sorted(payload.auths)
  };
}

function describeHttpFailure(status) {
  if (status === 400) {
    return "请求无效（400），请检查输入内容后重试。";
  }
  if (status === 401) {
    return "管理密钥无效或缺失（401）。已断开连接，请重新输入密钥。";
  }
  if (status === 403) {
    return "未授权（403）。可能未启用 CPA 远程管理、密钥错误，或当前 IP 被限制。";
  }
  if (status === 404) {
    return "管理接口不存在（404），请确认 CPA 与插件版本匹配。";
  }
  if (status >= 500) {
    return "CPA 服务端错误（" + status + "），请稍后重试。";
  }
  return "请求失败（" + status + "）。";
}

// Compose the management request. The key is only ever placed in the Authorization header.
function buildManagementRequest(key, options) {
  var opts = isPlainObject(options) ? options : {};
  var headers = { Accept: "application/json" };
  if (typeof key === "string" && key.length > 0) {
    headers.Authorization = "Bearer " + key;
  }
  var init = {
    method: typeof opts.method === "string" ? opts.method : "GET",
    credentials: "omit",
    cache: "no-store",
    mode: "same-origin",
    redirect: "error",
    headers: headers
  };
  if (typeof opts.body === "string") {
    init.body = opts.body;
    headers["Content-Type"] = "application/json";
  }
  return init;
}

/* ------------------------------------------------------------------- theming */

var THEME_TOKENS = [
  "--bg-secondary", "--bg-primary", "--bg-tertiary", "--bg-hover",
  "--text-primary", "--text-secondary", "--text-tertiary",
  "--muted-bg", "--muted-foreground", "--accent-bg",
  "--border-color", "--border-primary", "--border-hover",
  "--primary-color", "--primary-hover", "--primary-active", "--primary-contrast",
  "--success-color", "--warning-color", "--error-color", "--danger-color",
  "--radius-md", "--radius-lg", "--shadow", "--shadow-lg", "--header-height"
];

function resolveAppliedTheme(parentTheme, systemPrefersDark) {
  if (parentTheme === "dark" || parentTheme === "white" || parentTheme === "light") {
    return parentTheme;
  }
  return systemPrefersDark ? "dark" : "white";
}

function readParentTheme(parentWindow) {
  try {
    if (!parentWindow || (typeof window !== "undefined" && parentWindow === window)) {
      return null;
    }
    var parentDocument = parentWindow.document;
    if (!parentDocument || !parentDocument.documentElement) {
      return null;
    }
    var theme = parentDocument.documentElement.getAttribute("data-theme");
    if (theme === "dark" || theme === "white") {
      return theme;
    }
    return "light";
  } catch (err) {
    return null;
  }
}

function collectThemeTokens(readToken) {
  var tokens = {};
  if (typeof readToken !== "function") {
    return tokens;
  }
  for (var i = 0; i < THEME_TOKENS.length; i++) {
    var name = THEME_TOKENS[i];
    var value = readToken(name);
    if (typeof value === "string") {
      value = value.trim();
      if (value) {
        tokens[name] = value;
      }
    }
  }
  return tokens;
}

function applyThemeToRoot(root, applied, parentWindow) {
  root.setAttribute("data-theme", applied);
  if (!parentWindow || typeof window === "undefined" || typeof window.getComputedStyle !== "function") {
    return;
  }
  var tokens = {};
  try {
    var hostRoot = parentWindow.document.documentElement;
    var hostStyle = window.getComputedStyle(hostRoot);
    tokens = collectThemeTokens(function (name) {
      return hostStyle.getPropertyValue(name);
    });
  } catch (err) {
    tokens = {};
  }
  for (var i = 0; i < THEME_TOKENS.length; i++) {
    var name = THEME_TOKENS[i];
    if (typeof root.style.removeProperty === "function") {
      root.style.removeProperty(name);
    }
    if (Object.prototype.hasOwnProperty.call(tokens, name)) {
      root.style.setProperty(name, tokens[name]);
    }
  }
}

function prefersDarkScheme() {
  try {
    return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  } catch (err) {
    return false;
  }
}

function initTheme() {
  if (typeof document === "undefined" || !document.documentElement) {
    return;
  }
  var root = document.documentElement;
  var hostWindow = typeof window !== "undefined" ? window.parent : null;
  var hostTheme = readParentTheme(hostWindow);
  var choice = "auto";
  if (hostWindow && hostWindow !== window) root.setAttribute("data-embedded", "true");

  function reapply() {
    var observed = readParentTheme(hostWindow);
    var applied = observed === null && choice !== "auto" ? choice : resolveAppliedTheme(observed, prefersDarkScheme());
    applyThemeToRoot(root, applied, observed === null ? null : hostWindow);
  }

  reapply();

  var themeSelect = document.getElementById("theme-select");
  var loginTheme = document.getElementById("login-theme");
  function onThemeChange(elem) {
    if (!elem) return;
    choice = ["auto", "light", "white", "dark"].indexOf(elem.value) >= 0 ? elem.value : "auto";
    if (themeSelect && themeSelect !== elem) themeSelect.value = choice;
    if (loginTheme && loginTheme !== elem) loginTheme.value = choice;
    reapply();
  }
  if (themeSelect) themeSelect.addEventListener("change", function () { onThemeChange(themeSelect); });
  if (loginTheme) loginTheme.addEventListener("change", function () { onThemeChange(loginTheme); });

  if (hostTheme !== null && typeof MutationObserver === "function") {
    try {
      var observer = new MutationObserver(reapply);
      observer.observe(hostWindow.document.documentElement, {
        attributes: true,
        attributeFilter: ["data-theme"]
      });
    } catch (err) {
      // Cross-origin: keep static tokens.
    }
  }
  if (hostTheme === null) {
    try {
      var media = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)");
      if (media && typeof media.addEventListener === "function") {
        media.addEventListener("change", reapply);
      }
    } catch (err) {
      // No live system sync.
    }
  }
}

/* -------------------------------------------------------- browser credentials */

// Only this plugin's verified management login may enter browser storage.
function managementCredentials(win, namespace) {
  function store(name) {
    try { return win[name]; } catch (_) { return null; }
  }
  function remove(name) {
    try { var target = store(name); if (target) target.removeItem(namespace); } catch (_) { /* unavailable */ }
  }
  return {
    read: function () {
      for (var i = 0; i < 2; i++) {
        try {
          var target = store(i === 0 ? "localStorage" : "sessionStorage");
          var value = target && target.getItem(namespace);
          if (typeof value === "string" && value) return { key: value, persistent: i === 0 };
        } catch (_) { /* try the session store */ }
      }
      return null;
    },
    clear: function () { remove("localStorage"); remove("sessionStorage"); },
    save: function (key, remember) {
      remove("localStorage");
      remove("sessionStorage");
      if (remember) {
        try {
          var local = store("localStorage");
          if (!local) throw new Error();
          local.setItem(namespace, key);
          return { mode: "已记住管理登录", warning: "" };
        } catch (_) { /* fall back to session only */ }
      }
      try {
        var session = store("sessionStorage");
        if (!session) throw new Error();
        session.setItem(namespace, key);
        return {
          mode: "仅当前标签页会话",
          warning: remember ? "本地存储不可用，无法记住登录；仅在当前会话有效。" : ""
        };
      } catch (_) {
        return { mode: "仅当前页面内存", warning: "浏览器存储不可用，管理登录仅在当前页面内存有效。" };
      }
    }
  };
}

var api = {
  PLUGIN_ID: PLUGIN_ID,
  REFRESH_INTERVAL_MS: REFRESH_INTERVAL_MS,
  deriveEndpoints: deriveEndpoints,
  isSecureUiContext: isSecureUiContext,
  parseLimitInput: parseLimitInput,
  limitsValid: limitsValid,
  formatUsage: formatUsage,
  formatLevel: formatLevel,
  normalizeUsagePayload: normalizeUsagePayload,
  cloneConfigDraft: cloneConfigDraft,
  buildConfigPatch: buildConfigPatch,
  draftSignature: draftSignature,
  canonicalPatch: canonicalPatch,
  describeHttpFailure: describeHttpFailure,
  buildManagementRequest: buildManagementRequest,
  toCellText: toCellText,
  THEME_TOKENS: THEME_TOKENS,
  resolveAppliedTheme: resolveAppliedTheme,
  readParentTheme: readParentTheme,
  collectThemeTokens: collectThemeTokens,
  managementCredentials: managementCredentials
};

if (typeof module !== "undefined" && module.exports) {
  module.exports = api;
}

/* ---------------------------------------------------------------- DOM wiring */

function initUi() {
  var doc = document;
  function byId(id) { return doc.getElementById(id); }

  var el = {
    workspace: byId("workspace"),
    loginView: byId("login-view"),
    appShell: byId("app-shell"),
    mgmtKey: byId("mgmt-key"),
    authForm: byId("auth-form"),
    loginSubmit: byId("login-submit"),
    toggleKeyVisibility: byId("toggle-key-visibility"),
    rememberLogin: byId("remember-login"),
    insecureWarning: byId("insecure-warning"),
    loginError: byId("login-error"),
    loginWarning: byId("login-warning"),
    storageWarningApp: byId("storage-warning-app"),
    reloadBtn: byId("reload-btn"),
    logoutBtn: byId("logout-btn"),
    status: byId("status"),
    saveStatus: byId("save-status"),
    dirtyBadge: byId("dirty-badge"),
    defaultAdmission: byId("default-admission"),
    defaultSticky: byId("default-sticky"),
    providerGroups: byId("provider-groups"),
    staleCard: byId("stale-card"),
    staleList: byId("stale-list"),
    saveBtn: byId("save-btn"),
    discardBtn: byId("discard-btn")
  };

  if (!el.mgmtKey || !el.authForm || !el.providerGroups) {
    return;
  }

  var endpoints = deriveEndpoints(window.location);
  var credentials = managementCredentials(window, PLUGIN_ID + ".management-key:" + endpoints.usageUrl);
  var secureContext = false;
  var busy = false;
  var sessionKey = "";
  var generation = 0;
  var requests = [];
  var usageData = normalizeUsagePayload(null);
  var savedDraft = cloneConfigDraft(usageData.config);
  var draft = cloneConfigDraft(usageData.config);
  var savedSignature = draftSignature(savedDraft);
  var pollTimer = null;
  var LIST_FAILED_TEXT = "获取凭据列表失败，当前显示可能不完整。";

  function showLogin() {
    if (el.appShell) el.appShell.hidden = true;
    if (el.loginView) el.loginView.hidden = false;
    if (el.workspace) el.workspace.inert = false;
  }

  function showApp() {
    if (el.loginView) el.loginView.hidden = true;
    if (el.appShell) el.appShell.hidden = false;
  }

  function message(id, text) {
    var node = byId(id);
    if (!node) return;
    node.textContent = text || "";
    node.hidden = !text;
  }

  function setStatus(text, level) {
    if (!el.status) return;
    el.status.textContent = text;
    el.status.className = "status" + (level ? " " + level : "");
  }

  function setSaveStatus(text) {
    if (!el.saveStatus) return;
    el.saveStatus.textContent = text || "";
  }

  function isDirty() {
    var signature = draftSignature(draft);
    return signature === null || signature !== savedSignature;
  }

  function syncDirty() {
    var dirty = isDirty();
    if (el.dirtyBadge) el.dirtyBadge.hidden = !dirty;
    if (el.saveBtn) el.saveBtn.disabled = busy || !secureContext || !dirty;
    if (el.discardBtn) el.discardBtn.disabled = busy || !secureContext || !dirty;
  }

  function currentKey() {
    return sessionKey;
  }

  async function managementFetch(url, init, signal) {
    var ticket = generation;
    var controller = new AbortController();
    var external = init && init.signal;
    var abort = function () { controller.abort(); };
    if (external) {
      if (external.aborted) controller.abort();
      else if (external.addEventListener) external.addEventListener("abort", abort, { once: true });
    }
    if (!init) init = {};
    init.signal = controller.signal;
    init.redirect = "error";
    init.credentials = "omit";
    init.cache = "no-store";
    requests.push(controller);
    var timer = window.setTimeout(abort, 15000);
    try {
      var response = await fetch(url, init);
      if (ticket !== generation) throw new Error("管理会话已结束。");
      if (response.status === 401) {
        disconnect("管理密钥已失效，请重新登录（401）。");
        var unauthorized = new Error("管理认证失败。");
        unauthorized.status = 401;
        throw unauthorized;
      }
      var text = await response.text();
      if (ticket !== generation || controller.signal.aborted) throw new Error("管理会话已结束或请求超时。");
      return {
        status: response.status,
        ok: response.ok,
        text: function () { return Promise.resolve(text); },
        json: function () { return Promise.resolve().then(function () { return JSON.parse(text); }); }
      };
    } finally {
      window.clearTimeout(timer);
      requests = requests.filter(function (entry) { return entry !== controller; });
      if (external && external.removeEventListener) external.removeEventListener("abort", abort);
    }
  }

  function stopPolling() {
    if (pollTimer !== null) {
      window.clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function startPolling() {
    stopPolling();
    pollTimer = window.setInterval(function () {
      if (!busy && currentKey()) refreshUsage(false);
    }, REFRESH_INTERVAL_MS);
  }

  function disconnect(reason) {
    generation++;
    sessionKey = "";
    requests.forEach(function (controller) { controller.abort(); });
    requests = [];
    credentials.clear();
    stopPolling();
    if (el.mgmtKey) el.mgmtKey.value = "";
    if (el.mgmtKey) el.mgmtKey.type = "password";
    usageData = normalizeUsagePayload(null);
    savedDraft = cloneConfigDraft(usageData.config);
    draft = cloneConfigDraft(usageData.config);
    savedSignature = draftSignature(savedDraft);
    renderAll();
    message("login-warning", "");
    if (el.storageWarningApp) el.storageWarningApp.hidden = true;
    message("login-error", reason || "");
    showLogin();
  }

  function applySecurityGate() {
    secureContext = isSecureUiContext(window.location);
    showLogin();
    if (el.insecureWarning) el.insecureWarning.hidden = secureContext;
    if (el.mgmtKey) el.mgmtKey.disabled = !secureContext;
    if (el.loginSubmit) el.loginSubmit.disabled = !secureContext;
    if (el.rememberLogin) el.rememberLogin.disabled = !secureContext;
    if (el.toggleKeyVisibility) el.toggleKeyVisibility.disabled = !secureContext;
    setBusy(false);
  }

  function setBusy(flag) {
    busy = flag;
    var disabled = flag || !secureContext;
    if (el.loginSubmit) el.loginSubmit.disabled = disabled;
    if (el.mgmtKey) el.mgmtKey.disabled = disabled;
    if (el.reloadBtn) el.reloadBtn.disabled = disabled;
    if (el.logoutBtn) el.logoutBtn.disabled = disabled;
    if (el.defaultAdmission) el.defaultAdmission.disabled = disabled;
    if (el.defaultSticky) el.defaultSticky.disabled = disabled;
    syncDirty();
    syncInputsDisabled(disabled);
  }

  function syncInputsDisabled(disabled) {
    if (!el.providerGroups) return;
    var inputs = el.providerGroups.querySelectorAll("input");
    for (var i = 0; i < inputs.length; i++) {
      inputs[i].disabled = disabled || inputs[i].getAttribute("data-static") === "true";
    }
    var buttons = el.providerGroups.querySelectorAll("button");
    for (var b = 0; b < buttons.length; b++) {
      buttons[b].disabled = disabled;
    }
  }

  async function authenticate(key, persistent, restoring) {
    if (busy || !secureContext) return;
    if (!key) {
      message("login-error", "请输入 CPA 管理密钥。");
      if (el.mgmtKey && el.mgmtKey.focus) el.mgmtKey.focus();
      return;
    }
    generation++;
    var ticket = generation;
    sessionKey = key;
    message("login-error", "");
    message("login-warning", "");
    setBusy(true);
    try {
      var response = await managementFetch(endpoints.usageUrl, buildManagementRequest(key, { method: "GET" }));
      if (!response.ok) {
        throw new Error(response.status === 403
          ? "管理访问被拒绝（403），请检查远程管理权限或 IP 限制。"
          : describeHttpFailure(response.status));
      }
      var payload = await response.json();
      if (ticket !== generation) return;
      var stored = restoring ? {
        mode: persistent ? "已记住管理登录" : "仅当前标签页会话", warning: ""
      } : credentials.save(key, persistent);
      if (el.storageWarningApp) {
        el.storageWarningApp.textContent = stored.warning || "";
        el.storageWarningApp.hidden = !stored.warning;
      }
      usageData = normalizeUsagePayload(payload);
      savedDraft = cloneConfigDraft(usageData.config);
      draft = cloneConfigDraft(usageData.config);
      savedSignature = draftSignature(savedDraft);
      if (el.mgmtKey) el.mgmtKey.value = "";
      showApp();
      renderAll();
      if (!usageData.listOk) setStatus(LIST_FAILED_TEXT, "error");
      else setStatus(usageData.auths.length ? "已加载 " + usageData.auths.length + " 个凭据。" : "暂无凭据。", usageData.auths.length ? "ok" : "info");
      startPolling();
    } catch (error) {
      if (ticket !== generation) return;
      sessionKey = "";
      stopPolling();
      showLogin();
      message("login-error", error.message || "无法连接 CPA 管理接口，请手动重试。");
    } finally {
      key = "";
      setBusy(false);
    }
  }

  function usageTextFor(authID) {
    for (var i = 0; i < usageData.auths.length; i++) {
      if (usageData.auths[i].id === authID) {
        return usageData.auths[i];
      }
    }
    return null;
  }

  function buildLimitInputs(kind, owner, limitDraft, effective) {
    var wrap = doc.createElement("div");
    wrap.className = "limit-inputs";

    function makeInput(field, labelText, placeholder) {
      var label = doc.createElement("label");
      label.className = "limit-field";
      var span = doc.createElement("span");
      span.textContent = labelText;
      label.appendChild(span);
      var input = doc.createElement("input");
      input.type = "number";
      input.min = "0";
      input.step = "1";
      input.setAttribute("inputmode", "numeric");
      input.className = "limit-input";
      input.setAttribute("data-kind", kind);
      input.setAttribute("data-owner", owner);
      input.setAttribute("data-field", field);
      input.value = limitDraft[field] === undefined ? "" : limitDraft[field];
      if (placeholder) input.placeholder = placeholder;
      input.addEventListener("input", function () { onLimitInput(kind, owner, field, input.value); });
      label.appendChild(input);
      return { label: label, input: input };
    }

    var admission = makeInput("admission", "准入", effective ? String(effective.admission) : "");
    var sticky = makeInput("sticky", "粘性", effective ? String(effective.sticky) : "");
    wrap.appendChild(admission.label);
    wrap.appendChild(sticky.label);
    return wrap;
  }

  function renderStale() {
    if (!el.staleCard || !el.staleList) return;
    while (el.staleList.firstChild) el.staleList.removeChild(el.staleList.firstChild);
    if (!usageData.stale.length) {
      el.staleCard.hidden = true;
      return;
    }
    el.staleCard.hidden = false;
    usageData.stale.forEach(function (authID) {
      var item = doc.createElement("li");
      item.className = "stale-item";
      item.setAttribute("data-stale-id", authID);
      var text = doc.createElement("code");
      text.textContent = authID;
      item.appendChild(text);
      var remove = doc.createElement("button");
      remove.type = "button";
      remove.className = "btn btn-danger btn-sm";
      remove.textContent = "移除";
      remove.setAttribute("data-action", "remove-stale");
      remove.setAttribute("data-stale-id", authID);
      remove.addEventListener("click", function () {
        if (busy || !secureContext) return;
        delete draft.auths[authID];
        setSaveStatus("已从草稿移除失效配置，保存后生效。");
        renderAll();
      });
      item.appendChild(remove);
      el.staleList.appendChild(item);
    });
  }

  function renderProviderGroups() {
    if (!el.providerGroups) return;
    while (el.providerGroups.firstChild) el.providerGroups.removeChild(el.providerGroups.firstChild);

    var groups = usageData.groups;
    if (!groups.length) {
      var empty = doc.createElement("p");
      empty.className = "empty-cell";
      empty.textContent = usageData.listOk ? "暂无凭据。" : LIST_FAILED_TEXT;
      el.providerGroups.appendChild(empty);
      syncInputsDisabled(busy || !secureContext);
      return;
    }

    groups.forEach(function (group) {
      var section = doc.createElement("section");
      section.className = "provider-group";
      section.setAttribute("data-provider", group.provider);

      var header = doc.createElement("div");
      header.className = "provider-head";
      var title = doc.createElement("h3");
      title.className = "provider-title";
      title.textContent = group.provider || "未知提供商";
      header.appendChild(title);
      var providerDraft = draft.providers[group.provider] || { admission: "", sticky: "" };
      draft.providers[group.provider] = providerDraft;
      header.appendChild(buildLimitInputs("providers", group.provider, providerDraft, null));
      section.appendChild(header);

      var tableWrap = doc.createElement("div");
      tableWrap.className = "table-wrap";
      var table = doc.createElement("table");
      table.className = "limits-table";
      var thead = doc.createElement("thead");
      var headRow = doc.createElement("tr");
      ["凭据", "用量", "覆盖"].forEach(function (label) {
        var th = doc.createElement("th");
        th.scope = "col";
        th.textContent = label;
        headRow.appendChild(th);
      });
      thead.appendChild(headRow);
      table.appendChild(thead);

      var tbody = doc.createElement("tbody");
      group.auths.forEach(function (row) {
        var tr = doc.createElement("tr");
        tr.setAttribute("data-auth-id", row.id);
        var nameCell = doc.createElement("td");
        var name = doc.createElement("p");
        name.className = "auth-label";
        name.textContent = row.label;
        nameCell.appendChild(name);
        var idLine = doc.createElement("p");
        idLine.className = "auth-id";
        idLine.textContent = row.id;
        nameCell.appendChild(idLine);
        if (row.configured) {
          var source = doc.createElement("span");
          source.className = "level-badge";
          source.textContent = "AI 供应商";
          nameCell.appendChild(source);
        }
        if (row.level && row.level !== "unlimited") {
          var level = doc.createElement("span");
          level.className = "level-badge";
          level.textContent = formatLevel(row.level);
          nameCell.appendChild(level);
        }
        tr.appendChild(nameCell);

        var usageCell = doc.createElement("td");
        var usageSpan = doc.createElement("span");
        usageSpan.className = "usage-text";
        usageSpan.setAttribute("data-usage-for", row.id);
        usageSpan.textContent = row.usageText;
        usageCell.appendChild(usageSpan);
        tr.appendChild(usageCell);

        var overrideCell = doc.createElement("td");
        var authDraft = draft.auths[row.id] || { admission: "", sticky: "" };
        draft.auths[row.id] = authDraft;
        overrideCell.appendChild(buildLimitInputs("auths", row.id, authDraft, null));
        tr.appendChild(overrideCell);

        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      tableWrap.appendChild(table);
      section.appendChild(tableWrap);
      el.providerGroups.appendChild(section);
    });
    syncInputsDisabled(busy || !secureContext);
  }

  function renderDefaultInputs() {
    if (el.defaultAdmission) el.defaultAdmission.value = draft.default.admission;
    if (el.defaultSticky) el.defaultSticky.value = draft.default.sticky;
  }

  function renderAll() {
    renderDefaultInputs();
    renderProviderGroups();
    renderStale();
    syncDirty();
  }

  function onLimitInput(kind, owner, field, value) {
    if (busy || !secureContext) return;
    if (kind === "default") {
      draft.default[field] = value;
    } else if (kind === "providers") {
      if (!draft.providers[owner]) draft.providers[owner] = { admission: "", sticky: "" };
      draft.providers[owner][field] = value;
    } else if (kind === "auths") {
      if (!draft.auths[owner]) draft.auths[owner] = { admission: "", sticky: "" };
      draft.auths[owner][field] = value;
    }
    var built = buildConfigPatch(draft);
    if (!built.ok) {
      setSaveStatus(built.error);
    } else {
      setSaveStatus("");
    }
    syncDirty();
  }

  function updateUsageTexts() {
    if (!el.providerGroups) return;
    var spans = el.providerGroups.querySelectorAll("span[data-usage-for]");
    for (var i = 0; i < spans.length; i++) {
      var id = spans[i].getAttribute("data-usage-for");
      var row = usageTextFor(id);
      if (row) spans[i].textContent = row.usageText;
    }
  }

  async function refreshUsage(manual) {
    if (busy || !secureContext) return;
    var key = currentKey();
    if (!key) return;
    if (manual) {
      setBusy(true);
      setStatus("正在刷新用量…", "info");
    }
    try {
      var response = await managementFetch(endpoints.usageUrl, buildManagementRequest(key, { method: "GET" }));
      if (!response.ok) {
        if (manual) setStatus(describeHttpFailure(response.status), "error");
        return;
      }
      var payload = await response.json();
      usageData = normalizeUsagePayload(payload);
      var active = doc.activeElement;
      var focusInside = active && el.providerGroups && el.providerGroups.contains && el.providerGroups.contains(active);
      if (isDirty()) {
        renderStale();
        updateUsageTexts();
      } else {
        savedDraft = cloneConfigDraft(usageData.config);
        if (!focusInside && !(active && active === el.defaultAdmission) && !(active && active === el.defaultSticky)) {
          draft = cloneConfigDraft(usageData.config);
          savedSignature = draftSignature(savedDraft);
          renderAll();
        } else {
          savedSignature = draftSignature(savedDraft);
        }
      }
      if (manual) setStatus(usageData.listOk ? "已刷新用量。" : LIST_FAILED_TEXT, usageData.listOk ? "ok" : "error");
    } catch (err) {
      if (err.status === 401) return;
      if (manual) setStatus("无法连接 CPA 管理接口，请确认地址与网络。", "error");
    } finally {
      key = "";
      if (manual) setBusy(false);
    }
  }

  async function saveConfig() {
    if (busy || !secureContext) return;
    var key = currentKey();
    if (!key) {
      setStatus("请先输入 CPA 管理密钥。", "error");
      return;
    }
    var built = buildConfigPatch(draft);
    if (!built.ok) {
      setSaveStatus(built.error);
      return;
    }
    setBusy(true);
    setStatus("正在保存配置…", "info");
    setSaveStatus("");
    try {
      var response = await managementFetch(endpoints.configUrl, buildManagementRequest(key, {
        method: "PATCH",
        body: JSON.stringify(built.payload)
      }));
      if (!response.ok) {
        setStatus(describeHttpFailure(response.status), "error");
        return;
      }
      savedDraft = cloneConfigDraft(built.payload);
      savedSignature = draftSignature(savedDraft);
      setStatus("配置已保存。", "ok");
      setSaveStatus("");
      await refreshUsage(false);
    } catch (err) {
      if (err.status === 401) return;
      setStatus("无法连接 CPA 管理接口，请确认地址与网络。", "error");
    } finally {
      key = "";
      setBusy(false);
      syncDirty();
    }
  }

  if (el.authForm) {
    el.authForm.addEventListener("submit", function (event) {
      event.preventDefault();
      authenticate(el.mgmtKey ? el.mgmtKey.value : "", el.rememberLogin ? el.rememberLogin.checked : false, false);
    });
  }
  if (el.toggleKeyVisibility) {
    el.toggleKeyVisibility.addEventListener("click", function () {
      var visible = el.mgmtKey.type === "password";
      el.mgmtKey.type = visible ? "text" : "password";
      el.toggleKeyVisibility.setAttribute("aria-label", visible ? "隐藏密钥" : "显示密钥");
      el.toggleKeyVisibility.setAttribute("aria-pressed", String(visible));
    });
  }
  if (el.reloadBtn) el.reloadBtn.addEventListener("click", function () { refreshUsage(true); });
  if (el.logoutBtn) el.logoutBtn.addEventListener("click", function () { if (!busy) disconnect(); });
  if (el.saveBtn) el.saveBtn.addEventListener("click", saveConfig);
  if (el.discardBtn) {
    el.discardBtn.addEventListener("click", function () {
      if (busy) return;
      draft = cloneConfigDraft(savedDraft);
      savedSignature = draftSignature(savedDraft);
      setSaveStatus("");
      renderAll();
    });
  }
  if (el.defaultAdmission) {
    el.defaultAdmission.addEventListener("input", function () { onLimitInput("default", "default", "admission", el.defaultAdmission.value); });
  }
  if (el.defaultSticky) {
    el.defaultSticky.addEventListener("input", function () { onLimitInput("default", "default", "sticky", el.defaultSticky.value); });
  }

  applySecurityGate();
  renderAll();
  if (secureContext) {
    var restored = credentials.read();
    if (restored) {
      if (el.rememberLogin) el.rememberLogin.checked = restored.persistent;
      authenticate(restored.key, restored.persistent, true);
    }
  }
}

if (typeof document !== "undefined" && typeof window !== "undefined" && document.getElementById) {
  initTheme();
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initUi);
  } else {
    initUi();
  }
}
