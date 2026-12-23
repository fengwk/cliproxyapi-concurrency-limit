"use strict";

/*
 * Node built-in tests for the concurrency-limit dependency-free UI helpers and
 * management flows. Run with: node --test internal/web/ui.test.cjs
 *
 * ui.js is loaded as a CommonJS module and DOM flows run in an isolated vm
 * context against a minimal mock DOM and a scripted fetch.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const ui = require("./ui.js");
const DIR = __dirname;

const USAGE_PATH = "/v0/management/plugins/cliproxyapi-concurrency-limit/usage";
const CONFIG_PATH = "/v0/management/plugins/cliproxyapi-concurrency-limit/config";

/* ---------------------------------------------------------------- pure helpers */

test("deriveEndpoints keeps a reverse-proxy prefix before /v0", () => {
  const proxied = ui.deriveEndpoints({
    pathname: "/gateway/cliproxy/v0/resource/plugins/cliproxyapi-concurrency-limit/ui"
  });
  assert.equal(proxied.prefix, "/gateway/cliproxy");
  assert.equal(proxied.usageUrl, "/gateway/cliproxy" + USAGE_PATH);
  assert.equal(proxied.configUrl, "/gateway/cliproxy" + CONFIG_PATH);
});

test("deriveEndpoints works at the origin root", () => {
  const root = ui.deriveEndpoints({
    pathname: "/v0/resource/plugins/cliproxyapi-concurrency-limit/ui"
  });
  assert.equal(root.prefix, "");
  assert.equal(root.usageUrl, USAGE_PATH);
  assert.equal(root.configUrl, CONFIG_PATH);
});

test("plaintext HTTP is only allowed on loopback", () => {
  assert.equal(ui.isSecureUiContext({ protocol: "https:", hostname: "cpa.example.com" }), true);
  assert.equal(ui.isSecureUiContext({ protocol: "http:", hostname: "localhost" }), true);
  assert.equal(ui.isSecureUiContext({ protocol: "http:", hostname: "127.0.0.1" }), true);
  assert.equal(ui.isSecureUiContext({ protocol: "http:", hostname: "cpa.example.com" }), false);
});

test("parseLimitInput accepts non-negative integers and empty inheritance", () => {
  assert.deepEqual(ui.parseLimitInput("0", true), { ok: true, empty: false, value: 0 });
  assert.deepEqual(ui.parseLimitInput(" 12 ", true), { ok: true, empty: false, value: 12 });
  assert.deepEqual(ui.parseLimitInput("", true), { ok: true, empty: true, value: 0 });
  assert.deepEqual(ui.parseLimitInput("", false), { ok: true, empty: false, value: 0 });
  assert.equal(ui.parseLimitInput("-1", true).ok, false);
  assert.equal(ui.parseLimitInput("1.5", true).ok, false);
  assert.equal(ui.parseLimitInput("abc", true).ok, false);
});

test("limitsValid refuses sticky without admission", () => {
  assert.equal(ui.limitsValid(0, 0), true);
  assert.equal(ui.limitsValid(1, 0), true);
  assert.equal(ui.limitsValid(3, 1), true);
  assert.equal(ui.limitsValid(0, 1), false);
});

test("formatUsage renders per-pool usage and plain unlimited", () => {
  assert.equal(
    ui.formatUsage({ admission: 8, sticky: 2 }, { admission: 6, sticky: 2 }),
    "准入 6/8　粘性 2/2"
  );
  assert.equal(
    ui.formatUsage({ admission: 4, sticky: 0 }, { admission: 1, sticky: 0 }),
    "准入 1/4"
  );
  assert.equal(ui.formatUsage({ admission: 0, sticky: 0 }, { admission: 2, sticky: 0 }), "不限");
});

test("normalizeUsagePayload keeps plain rows and validates shapes", () => {
  const payload = ui.normalizeUsagePayload({
    auths: [
      { id: "codex-a", label: "Alpha", provider: "codex", effective: { admission: 8, sticky: 2 }, in_use: { admission: 6, sticky: 2 }, level: "provider" },
      { id: "codex-b", label: "<script>x</script>", provider: "codex", effective: { admission: 0, sticky: 0 }, in_use: { admission: 1, sticky: 0 }, level: "unlimited" },
      "not-an-object",
      { id: "" }
    ],
    groups: [{ provider: "codex" }, { provider: "claude" }, "bad"],
    stale_auth_ids: ["gone.json", "", 5],
    config: {
      default: { admission: 0, sticky: 0 },
      providers: { codex: { admission: 8, sticky: 2 } },
      auths: { "gone.json": { admission: 1, sticky: 0 } }
    }
  });
  assert.equal(payload.ok, true);
  assert.equal(payload.auths.length, 2);
  assert.equal(payload.auths[0].usageText, "准入 6/8　粘性 2/2");
  assert.equal(payload.auths[1].usageText, "不限");
  assert.equal(payload.auths[1].label, "<script>x</script>");
  assert.equal(payload.groups.length, 2);
  assert.deepEqual(payload.stale, ["gone.json"]);
  assert.deepEqual(payload.config.providers.codex, { admission: 8, sticky: 2 });
});

test("cloneConfigDraft and buildConfigPatch round-trip and omit empty overrides", () => {
  const draft = ui.cloneConfigDraft({
    default: { admission: 0, sticky: 0 },
    providers: { codex: { admission: 8, sticky: 2 }, empty: { admission: 0, sticky: 0 } },
    auths: { "a.json": { admission: 3, sticky: 1 }, "b.json": { admission: 0, sticky: 0 } }
  });
  assert.equal(draft.default.admission, "0");
  assert.equal(draft.providers.codex.admission, "8");
  assert.equal(draft.providers.empty.admission, "0");
  assert.equal(draft.auths["a.json"].sticky, "1");

  draft.providers.claude = { admission: "2", sticky: "" };
  const built = ui.buildConfigPatch(draft);
  assert.equal(built.ok, true);
  assert.deepEqual(built.payload.default, { admission: 0, sticky: 0 });
  assert.deepEqual(built.payload.providers, {
    codex: { admission: 8, sticky: 2 },
    empty: { admission: 0, sticky: 0 },
    claude: { admission: 2, sticky: 0 }
  });
  assert.deepEqual(built.payload.auths, {
    "a.json": { admission: 3, sticky: 1 },
    "b.json": { admission: 0, sticky: 0 }
  });

  // Clearing admission inherits again, even if sticky was left at 0.
  draft.providers.empty = { admission: "", sticky: "" };
  draft.auths["b.json"] = { admission: "", sticky: "0" };
  const cleared = ui.buildConfigPatch(draft).payload;
  assert.equal("empty" in cleared.providers, false);
  assert.equal("b.json" in cleared.auths, false);
});

test("saving another field keeps explicit unlimited overrides", async () => {
  const { get, requests, settle } = await mountUi({ usage: {
    auths: [{ id: "foo.json", label: "Foo", provider: "codex", effective: { admission: 0, sticky: 0 }, in_use: {}, level: "unlimited" }],
    groups: [{ provider: "codex" }], stale_auth_ids: [],
    config: { default: { admission: 3, sticky: 0 }, providers: { codex: { admission: 0, sticky: 0 } }, auths: { "foo.json": { admission: 0, sticky: 0 } } }
  } });
  get("default-admission").value = "4";
  get("default-admission").handlers.input();
  get("save-btn").handlers.click();
  await settle();
  const body = JSON.parse(requests.find((r) => r.init.method === "PATCH").init.body);
  assert.deepEqual(body, {
    default: { admission: 4, sticky: 0 },
    providers: { codex: { admission: 0, sticky: 0 } },
    auths: { "foo.json": { admission: 0, sticky: 0 } }
  });
});

test("a failed credential listing is reported", async () => {
  const { get } = await mountUi({ usage: { auths: [], groups: [], stale_auth_ids: [], auth_list_ok: false, config: {} } });
  assert.match(get("status").textContent, /获取凭据列表失败/);
});

test("buildConfigPatch rejects invalid values and sticky without admission", () => {
  const draft = ui.cloneConfigDraft({ default: { admission: 0, sticky: 0 } });
  draft.default.sticky = "2";
  assert.equal(ui.buildConfigPatch(draft).ok, false);

  const draft2 = ui.cloneConfigDraft({ default: { admission: 1, sticky: 0 } });
  draft2.providers.codex = { admission: "0", sticky: "1" };
  assert.equal(ui.buildConfigPatch(draft2).ok, false);

  const draft3 = ui.cloneConfigDraft({ default: { admission: 1, sticky: 0 } });
  draft3.auths["x.json"] = { admission: "-1", sticky: "" };
  assert.equal(ui.buildConfigPatch(draft3).ok, false);
});

test("draftSignature is stable across key order and detects edits", () => {
  const a = ui.cloneConfigDraft({
    default: { admission: 0, sticky: 0 },
    providers: { codex: { admission: 8, sticky: 2 }, claude: { admission: 4, sticky: 0 } },
    auths: {}
  });
  const b = ui.cloneConfigDraft({
    default: { admission: 0, sticky: 0 },
    providers: { claude: { admission: 4, sticky: 0 }, codex: { admission: 8, sticky: 2 } },
    auths: {}
  });
  assert.equal(ui.draftSignature(a), ui.draftSignature(b));
  b.providers.codex.admission = "9";
  assert.notEqual(ui.draftSignature(a), ui.draftSignature(b));
});

test("management credentials remember only their own namespace and clear both stores", () => {
  function storage(seed = {}) {
    const values = new Map(Object.entries(seed));
    return {
      getItem: (key) => values.get(key) || null,
      setItem: (key, value) => values.set(key, value),
      removeItem: (key) => values.delete(key),
      values
    };
  }
  const namespace = ui.PLUGIN_ID + ".management-key:/proxy/usage";
  const win = { localStorage: storage({ "host-credential": "untouched" }), sessionStorage: storage() };
  const login = ui.managementCredentials(win, namespace);
  assert.equal(login.read(), null);
  assert.equal(login.save("synthetic-management-key", true).warning, "");
  assert.deepEqual(login.read(), { key: "synthetic-management-key", persistent: true });
  login.clear();
  assert.equal(login.read(), null);
  assert.equal(win.localStorage.getItem("host-credential"), "untouched");
});

/* ---------------------------------------------------------------- DOM flows */

function matchesSelector(element, selector) {
  const spec = /^([a-zA-Z0-9_-]+|\*)?(?:\[([^\]=]+)(?:=['"]?([^'"\]]*)['"]?)?\])?$/.exec(selector.trim());
  if (!spec) return false;
  const tag = spec[1];
  const attr = spec[2];
  const value = spec[3];
  if (tag && element.tagName !== tag.toUpperCase()) return false;
  if (attr) {
    if (!Object.prototype.hasOwnProperty.call(element.attributes, attr)) return false;
    if (value !== undefined && element.attributes[attr] !== value) return false;
  }
  return true;
}

function createMockDom() {
  const registry = new Map();

  function makeElement(tag) {
    const el = {
      tagName: String(tag).toUpperCase(),
      children: [],
      attributes: {},
      handlers: {},
      listeners: {},
      textContent: "",
      className: "",
      id: "",
      value: "",
      disabled: false,
      hidden: false,
      title: "",
      style: {},
      focus() {},
      contains(node) {
        let current = node;
        while (current) {
          if (current === this) return true;
          current = current.parentNode;
        }
        return false;
      },
      removeAttribute(name) { delete this.attributes[name]; },
      addEventListener(name, handler) {
        this.handlers[name] = handler;
        (this.listeners[name] ||= []).push(handler);
      },
      appendChild(child) {
        this.children.push(child);
        child.parentNode = this;
        return child;
      },
      removeChild(child) {
        const index = this.children.indexOf(child);
        if (index >= 0) this.children.splice(index, 1);
        child.parentNode = null;
        return child;
      },
      setAttribute(name, value) {
        this.attributes[name] = String(value);
        if (name === "id") this.id = String(value);
      },
      getAttribute(name) {
        return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
      },
      querySelectorAll(selector) {
        const found = [];
        const walk = (node) => {
          for (const child of node.children) {
            if (matchesSelector(child, selector)) found.push(child);
            walk(child);
          }
        };
        walk(this);
        return found;
      },
      get firstChild() { return this.children.length ? this.children[0] : null; }
    };
    el.classList = {
      add(name) { this.toggle(name, true); },
      remove(name) { this.toggle(name, false); },
      contains(name) { return el.className.split(/\s+/).includes(name); },
      toggle(name, force) { return false; }
    };
    return el;
  }

  const body = makeElement("body");
  const documentElement = makeElement("html");
  return {
    document: {
      readyState: "complete",
      body,
      documentElement,
      activeElement: null,
      addEventListener() {},
      removeEventListener() {},
      createElement: makeElement,
      getElementById(id) {
        if (!registry.has(id)) {
          const element = makeElement("div");
          element.id = id;
          if (id === "remember-login") element.checked = true;
          body.appendChild(element);
          registry.set(id, element);
        }
        return registry.get(id);
      }
    }
  };
}

const BASE_USAGE = {
  auths: [
    { id: "codex-a", label: "Alpha", provider: "codex", effective: { admission: 8, sticky: 2 }, in_use: { admission: 6, sticky: 2 }, level: "provider" },
    { id: "codex-b", label: "Beta", provider: "codex", effective: { admission: 3, sticky: 1 }, in_use: { admission: 1, sticky: 0 }, level: "auth" }
  ],
  groups: [{ provider: "codex" }],
  stale_auth_ids: ["gone.json"],
  config: {
    default: { admission: 0, sticky: 0 },
    providers: { codex: { admission: 8, sticky: 2 } },
    auths: { "codex-b": { admission: 3, sticky: 1 }, "gone.json": { admission: 1, sticky: 0 } }
  }
};

async function mountUi(options) {
  const opts = options || {};
  const dom = createMockDom();
  const requests = [];
  const intervals = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, init });
    if (url.endsWith("/config") && init.method === "PATCH") {
      const resp = opts.patchResponse || { status: 200, body: { status: "ok" } };
      return { status: resp.status, ok: resp.status >= 200 && resp.status < 300, text: async () => JSON.stringify(resp.body) };
    }
    const resp = opts.usageResponse || { status: 200, body: opts.usage || BASE_USAGE };
    return { status: resp.status, ok: resp.status >= 200 && resp.status < 300, text: async () => JSON.stringify(resp.body) };
  };

  const sandbox = {
    document: dom.document,
    window: {
      location: opts.location || {
        protocol: "http:",
        hostname: "127.0.0.1",
        pathname: "/v0/resource/plugins/cliproxyapi-concurrency-limit/ui"
      },
      setTimeout,
      clearTimeout,
      setInterval(fn, ms) { intervals.push({ fn, ms }); return intervals.length; },
      clearInterval() {},
      addEventListener() {},
      removeEventListener() {}
    },
    AbortController,
    fetch: fetchImpl
  };
  sandbox.window.localStorage = opts.localStorage || undefined;
  sandbox.window.sessionStorage = opts.sessionStorage || undefined;
  vm.runInNewContext(fs.readFileSync(path.join(DIR, "ui.js"), "utf8"), sandbox);

  const get = (id) => dom.document.getElementById(id);
  const settle = async () => {
    for (let i = 0; i < 40; i++) {
      await new Promise((resolve) => setImmediate(resolve));
    }
  };

  if (!opts.skipLogin) {
    get("mgmt-key").value = "test-mgmt-key";
    get("auth-form").handlers.submit({ preventDefault() {} });
    await settle();
  }
  return { get, requests, settle, intervals, dom };
}

function findInputs(group, kind, owner) {
  return group.querySelectorAll("input").filter((input) =>
    input.getAttribute("data-kind") === kind && input.getAttribute("data-owner") === owner
  );
}

test("login loads usage and renders groups, usage text and stale entries", async () => {
  const { get, settle } = await mountUi();
  const groups = get("provider-groups");
  const sections = groups.querySelectorAll("section");
  assert.equal(sections.length, 1);
  assert.equal(sections[0].getAttribute("data-provider"), "codex");

  const rows = sections[0].querySelectorAll("tr");
  assert.equal(rows.length, 3); // header + 2 credentials
  const usageSpans = rows[1].querySelectorAll("span").filter((span) => span.getAttribute("data-usage-for") === "codex-a");
  assert.equal(usageSpans.length, 1);
  assert.equal(usageSpans[0].textContent, "准入 6/8　粘性 2/2");

  const stale = get("stale-list");
  assert.equal(stale.children.length, 1);
  assert.equal(stale.children[0].getAttribute("data-stale-id"), "gone.json");
  assert.equal(get("stale-card").hidden, false);
  assert.match(get("status").textContent, /已加载 2 个凭据/);

  // Auto-refresh timer is every 5 seconds.
  assert.equal(get("mgmt-key").value, "");
  assert.equal(get("app-shell").hidden, false);
});

test("auto-refresh polls usage every 5s", async () => {
  const { requests, intervals } = await mountUi();
  assert.equal(intervals.length, 1);
  assert.equal(intervals[0].ms, 5000);
  const before = requests.length;
  await intervals[0].fn();
  assert.ok(requests.length > before, "polling must issue a usage request");
});

test("saving sends complete default, providers and auths objects via PATCH", async () => {
  const { get, requests, settle } = await mountUi();
  const section = get("provider-groups").querySelectorAll("section")[0];

  const providerAdmission = findInputs(section, "providers", "codex")[0];
  providerAdmission.value = "9";
  providerAdmission.handlers.input();

  const authAdmission = findInputs(section, "auths", "codex-b")[0];
  authAdmission.value = "4";
  authAdmission.handlers.input();

  assert.equal(get("dirty-badge").hidden, false);
  assert.equal(get("save-btn").disabled, false);

  get("save-btn").handlers.click();
  await settle();

  const patch = requests.find((r) => r.url.endsWith("/config") && r.init.method === "PATCH");
  assert.ok(patch, "expected PATCH config request");
  assert.equal(patch.init.headers.Authorization, "Bearer test-mgmt-key");
  const body = JSON.parse(patch.init.body);
  assert.deepEqual(body.default, { admission: 0, sticky: 0 });
  assert.deepEqual(body.providers, { codex: { admission: 9, sticky: 2 } });
  assert.deepEqual(body.auths, {
    "codex-b": { admission: 4, sticky: 1 },
    "gone.json": { admission: 1, sticky: 0 }
  });
  assert.match(get("status").textContent, /配置已保存/);
});

test("removing a stale auth id drops it from the next PATCH", async () => {
  const { get, requests, settle } = await mountUi();
  const stale = get("stale-list").children[0];
  const removeButton = stale.querySelectorAll("button")[0];
  removeButton.handlers.click();
  assert.equal(get("dirty-badge").hidden, false);

  get("save-btn").handlers.click();
  await settle();

  const patch = requests.find((r) => r.url.endsWith("/config") && r.init.method === "PATCH");
  assert.ok(patch);
  const body = JSON.parse(patch.init.body);
  assert.equal(Object.prototype.hasOwnProperty.call(body.auths, "gone.json"), false);
  assert.ok(body.auths["codex-b"]);
});

test("discard restores the saved draft", async () => {
  const { get } = await mountUi();
  get("default-admission").value = "5";
  get("default-admission").handlers.input();
  assert.equal(get("save-btn").disabled, false);
  get("discard-btn").handlers.click();
  assert.equal(get("default-admission").value, "0");
  assert.equal(get("save-btn").disabled, true);
  assert.equal(get("dirty-badge").hidden, true);
});

test("invalid input blocks save with a Chinese message", async () => {
  const { get, requests, settle } = await mountUi();
  get("default-admission").value = "0";
  get("default-admission").handlers.input();
  get("default-sticky").value = "2";
  get("default-sticky").handlers.input();
  get("save-btn").handlers.click();
  await settle();
  assert.equal(requests.some((r) => r.url.endsWith("/config")), false);
  assert.match(get("save-status").textContent, /准入并发为 0/);
});

test("401 disconnects and returns to the login view", async () => {
  const { get, settle } = await mountUi({ usageResponse: { status: 401, body: { error: "unauthorized" } } });
  assert.equal(get("app-shell").hidden, true);
  assert.equal(get("login-view").hidden, false);
  assert.match(get("login-error").textContent, /401/);
});

test("insecure remote HTTP disables login", async () => {
  const { get } = await mountUi({
    skipLogin: true,
    location: { protocol: "http:", hostname: "cpa.example.com", pathname: "/v0/resource/plugins/cliproxyapi-concurrency-limit/ui" }
  });
  assert.equal(get("insecure-warning").hidden, false);
  assert.equal(get("mgmt-key").disabled, true);
  assert.equal(get("login-submit").disabled, true);
});

test("ui.html stays CSP compatible and free of inline handlers", () => {
  const html = fs.readFileSync(path.join(DIR, "ui.html"), "utf8");
  for (const forbidden of ["<style", " onclick=", " onload=", " onerror=", "javascript:"]) {
    assert.equal(html.includes(forbidden), false, "forbidden: " + forbidden);
  }
  assert.ok(html.includes('href="./ui.css"'));
  assert.ok(html.includes('src="./ui.js" defer'));
  assert.ok(html.includes("cliproxyapi-concurrency-limit"));
});

test("config.yaml API keys are marked as AI providers", async () => {
  const usage = JSON.parse(JSON.stringify(BASE_USAGE));
  usage.auths[0].configured = true;
  const { get } = await mountUi({ usage });
  const rows = get("provider-groups").querySelectorAll("tr");
  const badges = (row) => row.querySelectorAll("span").filter((s) => s.textContent === "AI 供应商").length;
  assert.equal(badges(rows[1]), 1);
  assert.equal(badges(rows[2]), 0);
});
