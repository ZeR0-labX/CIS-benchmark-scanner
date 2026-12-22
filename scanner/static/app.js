"use strict";

const byId = id => document.getElementById(id);
// Keep the active session, scan filters, and cross-page result selection in one UI state object.
const view = { csrf: "", user: null, roles: [], page: "home", run: null, rows: [], marked: new Map(),
  cursor: null, cursorStack: [], nextCursor: null, preflight: null, records: [] };

const labels = {
  queued:"排队", running:"执行中", canceling:"取消中", completed:"完成", partial:"部分完成", failed:"失败", canceled:"已取消", done:"完成",
  active:"已启用", draft:"草稿", disabled:"已停用", pass:"符合", fail:"不符合", not_applicable:"不适用",
  not_evaluated:"未评估", manual:"需人工核验", collection_error:"采集异常", not_executed:"未执行",
  critical:"严重", high:"高", medium:"中", low:"低", info:"信息", unrated:"未分级",
  confirmed:"已确认问题", false_positive:"误报", risk_request:"风险接受待审批", risk_accepted:"风险接受",
  risk_rejected:"风险接受驳回", risk_expired:"风险接受已到期", risk_inactive:"来源风险接受失效",
  manual_pass:"人工符合", manual_fail:"人工不符合", manual_na:"人工不适用", clear:"撤销当前复核",
  pending:"待复核",
  web:"Web 维护", file:"配置文件", demo:"模拟资产", password:"SSH 密码", key:"SSH 私钥",
  none:"不切换（直接以登录用户执行）", sudo:"sudo 切换 root", su:"su root 切换 root",
};
const severityKeys = ["critical","high","medium","low","info","unrated"];
const reviewChoices = ["confirmed","false_positive","risk_request","manual_pass","manual_fail","manual_na","clear"];
const errors = {
  INVALID_CREDENTIALS:"账号或密码有误", ROLE_FORBIDDEN:"账号没有此操作的权限", AUTH_REQUIRED:"请先登录",
  SELF_APPROVAL_FORBIDDEN:"请由另一位有审批权限的人员处理", TARGETS_AND_PACKS_REQUIRED:"请选择资产及规则 Profile",
  PACK_NOT_ACTIVE:"所选规则包尚未启用", NO_COMPATIBLE_TARGETS:"所选资产与规则包不匹配",
  REVIEW_VERSION_CONFLICT:"复核结论已更新，请刷新后重试", INVALID_VALID_UNTIL:"有效期须填写 YYYY-MM-DD 文本",
  REVIEW_DECISION_OR_REASON_INVALID:"请选择人工结论并填写理由", EXPORT_ROW_LIMIT:"可复核项超过 10,000，需缩小导出范围",
  ASSET_ID_INVALID:"资产 ID 仅支持字母、数字、点、下划线和连字符，且不能以 demo- 开头",
  ASSET_HOST_INVALID:"目标 IP 或主机名格式无效", ASSET_PORT_INVALID:"SSH 端口须为 1-65535 的整数",
  ASSET_USERNAME_INVALID:"SSH 用户名格式无效", HOST_KEY_INVALID:"SSH 主机公钥格式无效（支持 ssh-ed25519 / ssh-rsa / ecdsa-sha2-nistp256）",
  ASSET_SECRET_REQUIRED:"请填写 SSH 密码或私钥", SSH_PRIVATE_KEY_INVALID:"SSH 私钥格式无法解析，请检查私钥内容或口令",
  SSH_KEY_PASSPHRASE_REQUIRED:"该私钥已加密，请填写私钥口令", ASSET_PRODUCTS_INVALID:"请至少配置一个有效的产品版本与角色",
  ASSET_ALREADY_EXISTS:"该资产 ID 已存在", ASSET_MANAGED_BY_FILE:"该资产由 deploy/assets.json 文件维护，无法在页面覆盖",
  SSH_AUTH_FAILED:"SSH 认证失败，请检查用户名、密码或私钥", SSH_UNREACHABLE:"无法连接到目标 SSH 端口",
  HOST_KEY_CHANGED:"目标主机公钥与已登记公钥不一致", HOST_KEY_UNKNOWN:"目标主机公钥无效",
  ASSET_PRIVILEGE_MODE_INVALID:"切换 root 方式无效", ASSET_PRIVILEGE_SECRET_REQUIRED:"使用 su root 时必须填写 root 密码",
  PRIVILEGE_ESCALATION_FAILED:"切换 root 失败，请检查 sudo/root 密码或权限配置",
  CLEANUP_BLOCKED_BY_FORCE_COMMAND:"目标账号受 sshd ForceCommand 限制，无法通过 SSH 执行清理，请以 root 登录目标机手动删除 /opt/cis-scanner 和 /etc/cis-scanner",
  CLEANUP_PERMISSION_DENIED:"权限不足，部分扫描文件未能删除；请配置 root 登录或 sudo/su root 提权后重试",
  CLEANUP_FAILED:"目标机清理失败，请检查 SSH 权限或目标机环境",
  CLEANUP_UNSUPPORTED_FOR_DEMO:"模拟资产无需清理",
  PACK_ACTIVE_DELETE_FORBIDDEN:"请先停用该规则包后再删除",
  PACK_IN_USE:"该规则包已被历史扫描结果或映射引用，无法直接删除",
};

function el(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = text;
  if (className) item.className = className;
  return item;
}
function pill(value) {
  const node = el("span", labels[value] || value || "待复核", "pill");
  node.dataset.value = value || "pending";
  return node;
}
function action(text, fn, className) {
  const button = el("button", text, className);
  button.type = "button";
  button.addEventListener("click", () => run(fn, button));
  return button;
}
function notice(text, error = false) {
  const box = byId("notice");
  box.textContent = text || "";
  box.hidden = !text;
  box.classList.toggle("error", error);
}
function uuid() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
}
async function run(fn, button) {
  if (button) button.disabled = true;
  try { return await fn(); }
  catch (err) {
    if (err.message === "AUTH_REQUIRED") showLogin();
    const message = errors[err.message] || err.message;
    notice(message, true);
    if (byId("modal").open) {
      const body = byId("modal-body");
      body.querySelectorAll(".modal-error").forEach(node => node.remove());
      body.prepend(el("p", message, "modal-error"));
    }
    return undefined;
  } finally { if (button) button.disabled = false; }
}
function roles(...names) { return view.roles.some(role => names.includes(role)); }
// Send same-origin requests with the current CSRF token and decode structured API errors.
async function api(path, options = {}) {
  const method = options.method || "GET";
  const headers = { ...options.headers };
  if (view.csrf) headers["X-CSRF-Token"] = view.csrf;
  let body = options.body;
  if (body && !(body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  const response = await fetch("/api/v1" + path, { method, headers, body });
  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    throw Error(error.error || ("请求失败 " + response.status));
  }
  return options.download ? response.blob() : response.json();
}
const post = (path, body = {}, extra = {}) => api(path, { method:"POST", body, ...extra });
const dateTime = value => value ? new Date(value * 1000).toLocaleString("zh-CN") : "—";
const isActive = state => ["queued","running","canceling"].includes(state);
function download(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = el("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function upload(file) {
  const form = new FormData();
  form.append("file", file);
  return form;
}
function showLogin() {
  document.querySelectorAll(".screen").forEach(node => { node.hidden = true; });
  byId("login").hidden = false;
  byId("navigation").hidden = true;
  byId("account").hidden = true;
  view.csrf = "";
  view.user = null;
}
async function sessionOpened(user) {
  view.csrf = user.csrf;
  view.user = user.user;
  view.roles = user.roles;
  byId("login").hidden = true;
  byId("navigation").hidden = false;
  byId("account").hidden = false;
  byId("username").textContent = user.user;
  document.querySelector('[data-page="launch"]').hidden = !roles("admin","operator");
  await show("home");
}
async function show(page) {
  if (page === "launch" && !roles("admin","operator")) {
    notice("当前账号没有发起扫描权限。", true);
    return;
  }
  view.page = page;
  notice("");
  document.querySelectorAll(".screen").forEach(node => { node.hidden = node.id !== page; });
  document.querySelectorAll("nav button").forEach(node => {
    if (node.dataset.page === page) node.setAttribute("aria-current", "page");
    else node.removeAttribute("aria-current");
  });
  await { home:home, assets:assetsPage, packs:packPage, launch:launchPage, results:resultsPage }[page]();
}
function metric(title, value, handler) {
  const node = handler ? action("", handler, "metric") : el("div", undefined, "metric");
  node.append(el("strong", value), el("span", title));
  return node;
}
function listRow(left, right) {
  const row = el("div", undefined, "toolbar spread group");
  row.append(left, right);
  return row;
}
async function home() {
  const [assets, packs, records] = await Promise.all([api("/assets"), api("/rule-packs"), api("/scans")]);
  byId("home-metrics").replaceChildren(
    metric("已登记资产", assets.length), metric("启用规则包", packs.filter(p => p.state === "active").length),
    metric("正在执行", records.filter(r => isActive(r.state)).length),
    metric("近期扫描记录", records.length),
  );
  const recent = byId("recent");
  recent.replaceChildren();
  for (const record of records.slice(0, 8)) {
    recent.append(listRow(action(dateTime(record.created) + " · " + record.id.slice(0,8),
      async () => { view.run = record.id; view.marked.clear(); await show("results"); }, "link"), pill(record.state)));
  }
  if (!records.length) recent.append(el("p", "尚无扫描记录。", "empty"));
}
function openAssetModal(existing = null) {
  const form = el("form", undefined, "modal-form");
  const grid = el("div", undefined, "grid-form");
  const idInput = el("input");
  idInput.name = "id"; idInput.required = true; idInput.maxLength = 96;
  idInput.placeholder = "例如 docker-host-01";
  idInput.value = existing ? existing.id : "";
  if (existing) idInput.readOnly = true;
  const labelInput = el("input");
  labelInput.name = "label"; labelInput.required = true; labelInput.maxLength = 120;
  labelInput.placeholder = "例如 Docker 宿主机 01";
  labelInput.value = existing ? (existing.label || existing.id) : "";
  const hostInput = el("input");
  hostInput.name = "host"; hostInput.required = true; hostInput.maxLength = 253;
  hostInput.placeholder = "例如 192.168.1.100";
  hostInput.value = existing ? (existing.host || "") : "";
  const portInput = el("input");
  portInput.name = "port"; portInput.type = "number"; portInput.min = 1; portInput.max = 65535;
  portInput.value = existing ? String(existing.port || 22) : "22";
  const userInput = el("input");
  userInput.name = "username"; userInput.required = true; userInput.maxLength = 64;
  userInput.value = existing ? (existing.username || "cis-scan") : "cis-scan";
  const archSelect = el("select");
  archSelect.name = "architecture";
  selectOptions(archSelect, ["x86_64", "aarch64"]);
  archSelect.value = existing ? (existing.architecture || "x86_64") : "x86_64";
  grid.append(
    field("资产 ID", idInput), field("显示名称", labelInput),
    field("目标 IP / 主机名", hostInput), field("SSH 端口", portInput),
    field("SSH 用户名", userInput), field("CPU 架构", archSelect),
  );
  const hostKeyInput = el("input");
  hostKeyInput.name = "host_key"; hostKeyInput.required = true;
  hostKeyInput.placeholder = "ssh-ed25519 AAAA...";
  hostKeyInput.value = existing ? (existing.host_key || "") : "";
  const fpText = el("span", "", "muted");
  const probeBtn = action("自动获取公钥", async () => {
    const res = await post("/assets/probe-host-key", {
      host: hostInput.value.trim(),
      port: Number(portInput.value) || 22,
    });
    hostKeyInput.value = res.host_key;
    fpText.textContent = "已获取 " + res.key_type + " · 指纹 " + res.fingerprint;
  });
  const hostKeyRow = el("div", undefined, "inline-row");
  hostKeyRow.append(hostKeyInput, probeBtn);
  const hostKeyWrap = el("div");
  hostKeyWrap.append(el("label", "SSH 主机公钥"), hostKeyRow, fpText);
  const authSelect = el("select");
  authSelect.name = "auth_type";
  selectOptions(authSelect, ["password", "key"]);
  authSelect.value = existing ? (existing.auth_type || "password") : "password";
  const passInput = el("input");
  passInput.type = "password"; passInput.autocomplete = "new-password";
  passInput.placeholder = existing ? "留空则保持原密码不变" : "输入 SSH 登录密码";
  const passWrap = field("SSH 密码", passInput);
  const keyInput = el("textarea");
  keyInput.rows = 4;
  keyInput.placeholder = existing ? "留空则保持原私钥不变" : "粘贴 PEM / OpenSSH 私钥内容";
  const keyFile = el("input");
  keyFile.type = "file"; keyFile.hidden = true;
  keyFile.addEventListener("change", async () => {
    const file = keyFile.files[0];
    if (!file) return;
    keyInput.value = await file.text();
    keyFile.value = "";
  });
  const loadKeyBtn = action("从本地文件读取私钥", () => keyFile.click());
  const passphraseInput = el("input");
  passphraseInput.type = "password"; passphraseInput.autocomplete = "new-password";
  passphraseInput.placeholder = "若私钥未设口令可留空";
  const keyWrap = el("div", undefined, "modal-form");
  keyWrap.append(field("SSH 私钥内容", keyInput), loadKeyBtn, keyFile, field("私钥口令（可选）", passphraseInput));
  function toggleAuth() {
    const isPass = authSelect.value === "password";
    passWrap.hidden = !isPass;
    keyWrap.hidden = isPass;
    passInput.required = isPass && (!existing || existing.auth_type !== "password");
    keyInput.required = !isPass && (!existing || existing.auth_type !== "key");
  }
  authSelect.addEventListener("change", toggleAuth);
  toggleAuth();
  const privSelect = el("select");
  privSelect.name = "privilege_mode";
  selectOptions(privSelect, ["none", "sudo", "su"]);
  privSelect.value = existing ? (existing.privilege_mode || "none") : "none";
  const privPassInput = el("input");
  privPassInput.type = "password"; privPassInput.autocomplete = "new-password";
  const privPassWrap = field("切换 Root 密码", privPassInput);
  const privPassLabel = privPassWrap.firstChild;
  const privHint = el("span", "", "muted");
  function togglePriv() {
    const mode = privSelect.value;
    privPassWrap.hidden = mode === "none";
    privHint.hidden = mode === "none";
    if (mode === "sudo") {
      privPassLabel.textContent = "sudo 密码（免密 sudo 可留空）";
      privPassInput.placeholder = existing && existing.has_privilege_secret ? "留空则保持原 sudo 密码不变" : "填写当前 SSH 用户的 sudo 密码（免密留空）";
      privPassInput.required = false;
      privHint.textContent = "填写密码时使用 sudo -k -S 切换 root；留空时使用免密 sudo -n。";
    } else if (mode === "su") {
      privPassLabel.textContent = "root 密码";
      privPassInput.placeholder = existing && existing.privilege_mode === "su" && existing.has_privilege_secret ? "留空则保持原 root 密码不变" : "输入目标机 root 用户密码";
      privPassInput.required = !(existing && existing.privilege_mode === "su" && existing.has_privilege_secret);
      privHint.textContent = "使用 su root 切换到 root 用户并执行只读采集器。若直接用 root 登录，此处选“不切换”即可。";
    } else {
      privPassInput.required = false;
    }
  }
  privSelect.addEventListener("change", togglePriv);
  togglePriv();
  const prodSpecs = [
    { key: "docker", name: "Docker", defaultVer: "28.0.0", roles: ["linux", "swarm_enabled"] },
    { key: "ubuntu", name: "Ubuntu", defaultVer: "22.04.5", roles: ["server", "workstation"] },
    { key: "kubernetes", name: "Kubernetes", defaultVer: "1.33.0", roles: ["control_plane", "worker"] },
  ];
  const prodBox = el("div", undefined, "product-box");
  prodBox.append(el("strong", "目标产品与版本"));
  const prodControls = {};
  for (const spec of prodSpecs) {
    const cur = existing && existing.products ? existing.products[spec.key] : null;
    const enabled = el("input");
    enabled.type = "checkbox";
    enabled.checked = existing ? Boolean(cur) : spec.key === "docker";
    const ver = el("input");
    ver.value = cur ? cur.version : spec.defaultVer;
    ver.placeholder = "版本号";
    const roleBoxes = {};
    const row = el("div", undefined, "toolbar");
    const titleLabel = el("label", undefined, "choice");
    titleLabel.append(enabled, el("span", spec.name));
    row.append(titleLabel, ver);
    for (const roleName of spec.roles) {
      const rb = el("input");
      rb.type = "checkbox";
      rb.checked = cur ? cur.roles.includes(roleName) : (spec.key === "docker" && roleName === "linux") || (spec.key === "ubuntu" && roleName === "server") || (spec.key === "kubernetes" && roleName === "control_plane");
      roleBoxes[roleName] = rb;
      const rl = el("label", undefined, "choice");
      rl.append(rb, el("span", roleName));
      row.append(rl);
    }
    prodControls[spec.key] = { enabled, ver, roleBoxes };
    prodBox.append(row);
  }
  const extraGrid = el("div", undefined, "grid-form");
  const swarmInput = el("input");
  swarmInput.placeholder = "启用 swarm_enabled 时填写";
  swarmInput.value = existing ? (existing.swarm_id || "") : "";
  const clusterInput = el("input");
  clusterInput.placeholder = "启用 control_plane 时填写";
  clusterInput.value = existing ? (existing.cluster_id || "") : "";
  extraGrid.append(field("Swarm ID（可选）", swarmInput), field("Cluster ID（可选）", clusterInput));
  const submitBtn = el("button", existing ? "保存修改" : "保存资产", "primary");
  form.append(grid, hostKeyWrap, field("认证方式", authSelect), passWrap, keyWrap,
    field("切换 Root 方式", privSelect), privPassWrap, privHint, prodBox, extraGrid, submitBtn);
  form.addEventListener("submit", event => {
    event.preventDefault();
    run(async () => {
      const products = {};
      for (const [k, ctrl] of Object.entries(prodControls)) {
        if (!ctrl.enabled.checked) continue;
        const selectedRoles = Object.entries(ctrl.roleBoxes).filter(([, cb]) => cb.checked).map(([r]) => r);
        products[k] = { version: ctrl.ver.value.trim(), roles: selectedRoles };
      }
      const payload = {
        id: idInput.value.trim(),
        label: labelInput.value.trim(),
        host: hostInput.value.trim(),
        port: Number(portInput.value) || 22,
        username: userInput.value.trim(),
        host_key: hostKeyInput.value.trim(),
        auth_type: authSelect.value,
        secret: authSelect.value === "password" ? passInput.value : keyInput.value,
        passphrase: authSelect.value === "key" ? passphraseInput.value : null,
        privilege_mode: privSelect.value,
        privilege_secret: privSelect.value === "none" ? null : privPassInput.value,
        architecture: archSelect.value,
        swarm_id: swarmInput.value.trim() || null,
        cluster_id: clusterInput.value.trim() || null,
        products,
      };
      if (existing) {
        await api("/assets/" + encodeURIComponent(existing.id), { method: "PATCH", body: payload });
      } else {
        await post("/assets", payload);
      }
      byId("modal").close();
      await assetsPage();
      notice(existing ? "资产已更新。" : "资产已保存。");
    }, submitBtn);
  });
  modal(existing ? "编辑资产 · " + existing.id : "新增扫描资产", form);
}
function cleanupTarget(assetId) {
  const msg = "确定清理目标机 " + assetId + " 上的扫描残留文件？\n\n将删除：/opt/cis-scanner、/etc/cis-scanner、/usr/bin/cis-read-only-collector、/usr/local/bin/cis-read-only-collector、/etc/sudoers.d/cis-scanner、/etc/ssh/sshd_config.d/cis-scan.conf。\n（清理后若需再次扫描，需重新部署采集器。）";
  if (!window.confirm(msg)) return;
  return post("/assets/" + encodeURIComponent(assetId) + "/cleanup").then(res => {
    notice(res.already_clean
      ? "目标机 " + assetId + " 已无残留扫描文件。"
      : "已清理 " + assetId + " 残留文件：" + res.removed.join("、"));
  });
}
async function assetsPage() {
  const assets = await api("/assets");
  const canManage = roles("admin", "operator");
  byId("new-asset").hidden = !canManage;
  const list = byId("asset-list");
  list.replaceChildren();
  for (const asset of assets) {
    const card = el("article", undefined, "pack");
    const head = el("div", undefined, "toolbar spread");
    const badges = el("div", undefined, "toolbar");
    badges.append(pill(asset.source || asset.mode));
    if (asset.mode === "ssh") {
      badges.append(pill(asset.auth_type || "key"));
      if (asset.privilege_mode && asset.privilege_mode !== "none") badges.append(pill(asset.privilege_mode));
    }
    head.append(el("h2", asset.label || asset.id), badges);
    const meta = asset.mode === "ssh"
      ? `${asset.id} · ${asset.username}@${asset.host}:${asset.port || 22}`
      : `${asset.id} · 模拟资产`;
    const prodSummary = Object.entries(asset.products || {})
      .map(([name, info]) => `${name} ${info.version} (${(info.roles || []).join(", ")})`)
      .join(" · ");
    card.append(head, el("p", meta), el("p", prodSummary || "未配置产品"));
    if (canManage && asset.mode === "ssh") {
      const bar = el("div", undefined, "toolbar");
      bar.append(action("测试 SSH 连接", async () => {
        await post("/assets/" + encodeURIComponent(asset.id) + "/test");
        notice("SSH 连接与认证成功：" + asset.id);
      }));
      bar.append(action("清理目标残留", () => cleanupTarget(asset.id)));
      if (asset.source === "web") {
        bar.append(action("编辑", () => openAssetModal(asset)));
        bar.append(action("删除", async () => {
          if (!window.confirm("确定删除资产 " + asset.id + "？")) return;
          await api("/assets/" + encodeURIComponent(asset.id), { method: "DELETE" });
          await assetsPage();
          notice("已删除资产 " + asset.id);
        }, "danger"));
      }
      card.append(bar);
    }
    list.append(card);
  }
  if (!assets.length) list.append(el("p", "尚无登记资产，点击右上角「新增资产」添加目标主机。", "empty"));
}
async function packPage() {
  const [packs, mappings] = await Promise.all([api("/rule-packs"), api("/mappings")]);
  byId("pack-upload-label").hidden = !roles("admin", "maintainer");
  byId("mapping-form").hidden = !roles("admin", "maintainer");
  const list = byId("pack-list");
  list.replaceChildren();
  for (const pack of packs) {
    const card = el("article", undefined, "pack");
    const head = el("div", undefined, "toolbar spread");
    head.append(el("h2", pack.title + " " + pack.version), pill(pack.state));
    card.append(head);
    if (pack.target_versions) card.append(el("p", pack.target_versions, "muted"));
    card.append(el("p", [pack.counts.total + " 项", pack.counts.probe_defined + " 个探针",
      pack.counts.pending_adapter + " 项未适配", pack.counts.manual + " 项人工核验"].join(" · ")));
    const profiles = el("p", pack.profiles.map(p => p.id + " " + p.expanded_count).join(" · "));
    card.append(profiles, el("code", pack.digest));
    const actions = el("div", undefined, "toolbar");
    if (roles("admin","approver")) {
      const verb = pack.state === "active" ? "disable" : "publish";
      actions.append(action(verb === "publish" ? "审批并启用" : "停用",
        async () => { await post("/rule-packs/" + pack.digest + "/" + verb); await packPage(); }));
    }
    if (roles("admin","maintainer")) {
      const delBtn = action("删除", async () => {
        if (pack.state === "active") {
          notice("请先停用该规则包后再删除。", true);
          return;
        }
        if (!window.confirm("确定要删除规则包「" + pack.title + " " + pack.version + "」吗？")) return;
        try {
          await api("/rule-packs/" + pack.digest, {method: "DELETE"});
          notice("规则包已删除。");
          await packPage();
        } catch (err) {
          if (err && err.message === "PACK_IN_USE") {
            if (window.confirm("该规则包已被历史扫描结果或映射引用，是否连同关联的历史结果一并强制删除？")) {
              await api("/rule-packs/" + pack.digest + "?force=1", {method: "DELETE"});
              notice("规则包及关联记录已强制删除。");
              await packPage();
            }
          } else {
            throw err;
          }
        }
      }, "ghost");
      if (pack.state === "active") delBtn.disabled = true;
      actions.append(delBtn);
    }
    if (actions.children.length) card.append(actions);
    list.append(card);
  }
  if (!packs.length) list.append(el("p", "尚无可选规则包。", "empty"));
  const content = byId("mappings");
  content.replaceChildren();
  for (const map of mappings) {
    const info = el("div");
    info.append(el("strong", map.src_rule + " → " + map.dst_rule), el("p", map.reason));
    const buttons = el("div", undefined, "toolbar");
    buttons.append(pill(map.state));
    if (roles("admin","approver")) {
      const verb = map.state === "active" ? "disable" : "publish";
      buttons.append(action(verb === "publish" ? "审核并启用" : "停用",
        async () => { await post("/mappings/" + map.id + "/" + verb); await packPage(); }));
    }
    content.append(listRow(info, buttons));
  }
  if (!mappings.length) content.append(el("p", "暂无映射。", "empty"));
}
function choice(parent, text, name, value, pack) {
  const label = el("label", undefined, "choice");
  const input = el("input");
  input.type = "checkbox";
  input.name = name;
  input.value = value;
  if (pack) input.dataset.pack = pack;
  label.append(input, el("span", text));
  parent.append(label);
}
// Group selected profiles by their immutable rule pack digest before preflight.
function scanPayload() {
  const targets = [...document.querySelectorAll('input[name="target"]:checked')].map(e => e.value);
  const grouped = new Map();
  for (const node of document.querySelectorAll('input[name="profile"]:checked')) {
    if (!grouped.has(node.dataset.pack)) grouped.set(node.dataset.pack, []);
    grouped.get(node.dataset.pack).push(node.value);
  }
  return {
    targets,
    packs: [...grouped].map(([digest, profiles]) => ({digest, profiles})),
    compatibility_mode: byId("compatibility-mode").value || "strict",
  };
}
function resetPreflight() {
  view.preflight = null;
  byId("start-scan").disabled = true;
  byId("preflight").hidden = true;
}
async function launchPage() {
  const [assets, packs] = await Promise.all([api("/assets"),api("/rule-packs")]);
  resetPreflight();
  const assetBox = byId("asset-options");
  const profileBox = byId("profile-options");
  assetBox.replaceChildren();
  profileBox.replaceChildren();
  for (const asset of assets) choice(assetBox, (asset.label || asset.id) + (asset.mode === "demo" ? "（模拟）" : ""), "target", asset.id);
  for (const pack of packs.filter(p => p.state === "active")) {
    const group = el("div", undefined, "group");
    group.append(el("strong", pack.title + " " + pack.version));
    if (pack.target_versions) group.append(el("p", pack.target_versions, "muted"));
    for (const p of pack.profiles) choice(group, p.source_label + " · " + p.expanded_count + " 项", "profile", p.id, pack.digest);
    profileBox.append(group);
  }
  if (!assets.length) assetBox.append(el("p", "请先在部署端登记授权资产。", "empty"));
  if (!profileBox.children.length) profileBox.append(el("p", "请先在规则管理中审批并启用规则包。", "empty"));
}
function selectOptions(node, options, first) {
  node.replaceChildren();
  if (first !== undefined) node.append(new Option(first, ""));
  for (const x of options) node.append(new Option(labels[x] || x, x));
}
function refreshSelection() {
  byId("selection-caption").textContent = view.marked.size ? "已选择 " + view.marked.size + " 项" : "";
  const selectable = view.rows.filter(row => row.verdict === "fail" || row.verdict === "manual");
  byId("select-page").checked = selectable.length > 0 && selectable.every(row => view.marked.has(row.id));
}
async function resultsPage() {
  view.records = await api("/scans");
  const select = byId("run-select");
  select.replaceChildren();
  if (!view.records.length) {
    select.append(new Option("尚无扫描", ""));
    view.run = null;
  } else {
    for (const record of view.records) select.append(new Option(
      dateTime(record.created) + " · " + record.id.slice(0,8) + " · " + labels[record.state], record.id));
    if (!view.records.some(r => r.id === view.run)) view.run = view.records[0].id;
    select.value = view.run;
  }
  view.cursor = null;
  view.cursorStack = [];
  await findings();
}
function filters(cursor) {
  const query = new URLSearchParams();
  for (const [id, param] of [["severity-filter","severity"],["verdict-filter","verdict"],["review-filter","review_state"]]) {
    if (byId(id).value) query.set(param, byId(id).value);
  }
  if (cursor) query.set("cursor", cursor);
  return query;
}
// Refresh coverage and result rows together. Ignore responses for a scan the user has already left.
async function findings() {
  const current = view.run;
  byId("findings").hidden = !current;
  byId("coverage-box").hidden = !current;
  byId("review-actions").hidden = !roles("admin","auditor");
  if (!current) {
    byId("run-summary").textContent = "尚无扫描记录。";
    byId("severities").replaceChildren();
    byId("cancel-run").hidden = true;
    return;
  }
  const query = filters(view.cursor);
  const [scan, results] = await Promise.all([api("/scans/" + current),api("/scans/" + current + "/results?" + query)]);
  if (view.run !== current || view.page !== "results") return;
  view.runState = scan.state;
  const option = byId("run-select").selectedOptions[0];
  if (option) option.textContent = dateTime(scan.created) + " · " + current.slice(0,8) + " · " + labels[scan.state];
  byId("select-filter").hidden = !roles("admin","auditor");
  const demo = scan.preflight.some(row => row.target.startsWith("demo-"));
  byId("run-summary").textContent = labels[scan.state] + " · 已记录 " + scan.recorded + "/" + scan.planned
    + (scan.compatibility_mode === "compatible" ? " · 兼容模式" : "")
    + (scan.incomplete ? " · 覆盖不完整" : "") + (demo ? " · 模拟资产" : "")
    + (scan.automatic_pass_rate === null ? "" : " · 自动检查通过率 " + (scan.automatic_pass_rate*100).toFixed(1) + "%");
  byId("cancel-run").hidden = !roles("admin","operator") || !["queued","running"].includes(scan.state);
  const coverage = byId("coverage");
  coverage.replaceChildren(el("p", Object.entries(scan.coverage).map(([key,n]) => (labels[key] || key) + " " + n).join(" · ") || "暂无结果。"));
  for (const target of scan.targets) {
    const right = el("div", undefined, "toolbar");
    right.append(pill(target.state));
    if (roles("admin", "operator") && !target.target_id.startsWith("demo-") && !isActive(scan.state)) {
      right.append(action("清理目标残留", () => cleanupTarget(target.target_id)));
    }
    coverage.append(listRow(el("span", target.target_id), right));
  }
  byId("severities").replaceChildren(...severityKeys.map(key => {
    const item = metric(labels[key] + "告警", scan.severities[key] || 0, async () => {
      byId("severity-filter").value = byId("severity-filter").value === key ? "" : key;
      byId("verdict-filter").value = "fail";
      view.cursor = null;
      view.cursorStack = [];
      await findings();
    });
    item.setAttribute("aria-pressed", String(byId("severity-filter").value === key));
    return item;
  }));
  view.rows = results.rows;
  view.nextCursor = results.next_cursor;
  const tbody = byId("result-rows");
  tbody.replaceChildren();
  for (const row of view.rows) {
    const tr = el("tr");
    const check = el("input");
    check.type = "checkbox";
    check.dataset.id = row.id;
    check.setAttribute("aria-label", "选择 " + row.clause);
    check.disabled = !["fail","manual"].includes(row.verdict);
    check.checked = view.marked.has(row.id);
    check.addEventListener("change", () => {
      if (check.checked) view.marked.set(row.id, row.stamp);
      else view.marked.delete(row.id);
      refreshSelection();
    });
    for (const cell of [check, el("span", row.target_id),
      action(row.clause + "  " + row.title, () => detail(row.id), "link"),
      pill(row.severity), pill(row.verdict), pill(row.stamp[1])]) {
      const td = el("td");
      td.append(cell);
      tr.append(td);
    }
    tbody.append(tr);
  }
  if (!view.rows.length) {
    const tr = el("tr"), td = el("td", "没有匹配的检查结果。", "empty");
    td.colSpan = 6;
    tr.append(td);
    tbody.append(tr);
  }
  byId("first-page").disabled = view.cursorStack.length === 0;
  byId("prev-page").disabled = view.cursorStack.length === 0;
  byId("next-page").disabled = !view.nextCursor;
  refreshSelection();
}
function modal(title, ...children) {
  const dialog = byId("modal");
  byId("modal-title").textContent = title;
  byId("modal-body").replaceChildren(...children);
  if (!dialog.open) dialog.showModal();
}
function field(title, input) {
  const label = el("label", title);
  label.append(input);
  return label;
}
function reviewForm(choices, submit) {
  const form = el("form", undefined, "modal-form");
  const selector = el("select");
  selectOptions(selector, choices);
  const reason = el("textarea");
  reason.required = true;
  reason.maxLength = 1500;
  const date = el("input");
  date.type = "date";
  const until = field("有效期", date);
  function expiry() { until.hidden = selector.value !== "risk_request"; date.required = !until.hidden; }
  selector.addEventListener("change", expiry);
  expiry();
  const button = el("button", "提交", "primary");
  form.append(field("结论", selector), field("理由", reason), until, button);
  form.addEventListener("submit", event => {
    event.preventDefault();
    run(() => submit({decision:selector.value,reason:reason.value,valid_until:until.hidden ? null : date.value}), button);
  });
  return form;
}
async function detail(id) {
  const data = await api("/results/" + id);
  const r = data.result, src = data.rule.source;
  const details = [
    el("p", r.target_id + " · " + data.source.filename + " · 印刷页 " + src.printed_page + " · Audit PDF 页 " + src.audit_pdf_page),
    el("p", data.rule.audit.description_excerpt || data.rule.audit.criteria),
  ];
  const cmdRows = Array.isArray(r.evidence) ? r.evidence.filter(item => item && (item.command || item.output)) : [];
  if (cmdRows.length) {
    const blocks = cmdRows.map(item =>
      (item.command ? "$ " + item.command + "\n" : "") + (item.output || "(无输出)")
    ).join("\n\n---\n\n");
    details.push(el("h2", "执行命令与实际输出"), el("pre", blocks));
  }
  const cleanEvidence = Array.isArray(r.evidence)
    ? r.evidence.map(item => {
        if (!item || typeof item !== "object") return item;
        const copy = {...item};
        delete copy.command;
        delete copy.output;
        return Object.keys(copy).length ? copy : null;
      }).filter(item => item !== null)
    : r.evidence;
  details.push(
    el("h2", "证据与判定"), el("pre", JSON.stringify({判定:labels[r.verdict], 原因:r.reason, 证据:cleanEvidence && cleanEvidence.length !== 0 ? cleanEvidence : null}, null, 2)),
    el("h2", "修复方案（CIS Remediation）"), el("p", data.rule.remediation.recommendation_zh),
  );
  if (data.rule.remediation.source_excerpt) {
    const remPre = el("pre", data.rule.remediation.source_excerpt, "remediation-text");
    details.push(remPre);
  }
  if (data.history.length) {
    const history = el("details");
    history.append(el("summary", "复核记录"));
    for (const row of data.history) history.append(el("p", [dateTime(row.created),row.actor,labels[row.decision],row.reason].join(" · ")));
    details.push(history);
  }
  if (roles("admin","auditor") && ["fail","manual"].includes(r.verdict)) {
    const choices = r.verdict === "manual" ? ["manual_pass","manual_fail","manual_na"] : ["confirmed","false_positive","risk_request"];
    if (r.verdict === "manual" && r.stamp[1] === "manual_fail") choices.push("confirmed","false_positive","risk_request");
    if (r.stamp[1]) choices.push("clear");
    details.push(reviewForm(choices, async input => {
      await post("/results/" + id + "/review", {...input,expected:r.stamp});
      byId("modal").close();
      view.marked.delete(id);
      await findings();
      notice("复核已保存。");
    }));
  }
  if (roles("admin","approver") && r.stamp[1] === "risk_request") {
    const reason = el("input"), controls = el("div", undefined, "toolbar");
    const submit = async decision => {
      await post("/results/" + id + "/risk", {action:decision,reason:reason.value,expected:r.stamp});
      byId("modal").close();
      await findings();
    };
    controls.append(field("审批理由", reason), action("批准", () => submit("approve"), "primary"),
      action("驳回", () => submit("reject")));
    details.push(controls);
  }
  modal(r.clause + "  " + r.title, ...details);
}
// Commit the server-side preview for the captured scan, then offer its per-row receipt.
function confirmPreview(title, op, preview, capturedRun = view.run) {
  const c = preview.counts || {eligible:preview.count,error:0,skipped:0};
  const line = el("p", "可提交 " + c.eligible + " 项 · 跳过 " + c.skipped + " 项 · 错误 " + c.error + " 项");
  modal(title, line, action("确认并应用", async () => {
    const receipt = await post("/scans/" + capturedRun + "/" + op + "/" + preview.preview + "/commit");
    view.marked.clear();
    await findings();
    modal("处理回执", el("p", "成功 " + receipt.counts.applied + " 项 · 错误 " + receipt.counts.error + " 项 · 跳过 " + receipt.counts.skipped + " 项"),
      action("下载逐行回执", async () => {
        const data = await api("/scans/" + capturedRun + "/receipts/" + preview.preview, {download:true});
        download(data, "receipt-" + preview.preview.slice(0,8) + ".xlsx");
      }));
  }, "primary"));
}

document.querySelectorAll("nav button").forEach(node => node.addEventListener("click", () => run(() => show(node.dataset.page))));
document.querySelectorAll("[data-go]").forEach(node => node.addEventListener("click", () => run(() => show(node.dataset.go))));
byId("login-form").addEventListener("submit", event => {
  event.preventDefault();
  run(async () => {
    const form = event.currentTarget || byId("login-form");
    const user = await post("/login", Object.fromEntries(new FormData(form)));
    form.reset();
    await sessionOpened(user);
  });
});
byId("logout").addEventListener("click", () => run(async () => { await post("/logout"); showLogin(); }));
byId("new-asset").addEventListener("click", () => openAssetModal(null));
byId("pack-upload-label").addEventListener("click", () => byId("pack-upload").click());
byId("choose-import-review").addEventListener("click", () => byId("import-review").click());
byId("pack-upload").addEventListener("change", event => run(async () => {
  const file = event.target.files[0];
  if (!file) return;
  event.target.value = "";
  await post("/rule-packs/import", upload(file));
  await packPage();
  notice("已导入规则包，等待审批。");
}));
byId("mapping-form").addEventListener("submit", event => {
  event.preventDefault();
  run(async () => { await post("/mappings", Object.fromEntries(new FormData(byId("mapping-form")))); await packPage(); });
});
byId("scan-form").addEventListener("change", resetPreflight);
byId("scan-form").addEventListener("submit", event => {
  event.preventDefault();
  run(async () => {
    const payload = scanPayload();
    const preview = await post("/scans/preflight", payload);
    if (JSON.stringify(scanPayload()) !== JSON.stringify(payload)) return;
    view.preflight = {payload,key:uuid()};
    byId("preflight").hidden = false;
    byId("start-scan").disabled = preview.targets === 0;
    const rows = [el("p", "可执行目标 " + preview.targets + " 个，计划检查 " + preview.checks + " 项。")];
    for (const entry of preview.matrix) {
      const statusText = entry.compatible
        ? (entry.warning ? "可执行（兼容放行：" + entry.warning + "）" : "可执行")
        : entry.reason;
      rows.push(el("p", entry.target + " · " + entry.pack + " · " + statusText));
    }
    byId("preflight-output").replaceChildren(...rows);
  });
});
byId("start-scan").addEventListener("click", () => run(async () => {
  if (!view.preflight) return;
  const info = view.preflight;
  const run = await post("/scans", info.payload, {headers:{"Idempotency-Key":info.key}});
  view.run = run.scan_id;
  view.marked.clear();
  await show("results");
}, byId("start-scan")));
byId("run-select").addEventListener("change", event => {
  view.run = event.target.value; view.cursor = null; view.cursorStack = []; view.marked.clear();
  run(findings);
});
byId("cancel-run").addEventListener("click", () => run(async () => {
  if (window.confirm("取消本次扫描？已提交结果会保留。")) { await post("/scans/" + view.run + "/cancel"); await findings(); }
}));
byId("refresh-results").addEventListener("click", () => run(findings));
for (const [id, values] of [["severity-filter",severityKeys],["verdict-filter",["fail","manual","pass","not_applicable","not_evaluated","collection_error"]],["review-filter",["pending",...reviewChoices.filter(x => x !== "clear"),"risk_accepted","risk_rejected"]]]) {
  selectOptions(byId(id), values, "全部");
  byId(id).addEventListener("change", () => { view.cursor = null; view.cursorStack = []; run(findings); });
}
byId("verdict-filter").value = "fail";
byId("select-page").addEventListener("change", event => {
  const checked = event.target.checked;
  for (const row of view.rows.filter(r => r.verdict === "fail" || r.verdict === "manual")) {
    if (checked) view.marked.set(row.id, row.stamp);
    else view.marked.delete(row.id);
  }
  byId("result-rows").querySelectorAll('input[type="checkbox"]:not(:disabled)').forEach(box => {
    box.checked = view.marked.has(box.dataset.id);
  });
  refreshSelection();
});
byId("select-filter").addEventListener("click", event => run(async () => {
  const id = view.run;
  const query = filters();
  const chosen = new Map();
  let cursor = null;
  let pages = 0;
  do {
    if (cursor) query.set("cursor", cursor);
    const response = await api("/scans/" + id + "/results?" + query);
    for (const row of response.rows) {
      if (row.verdict === "fail" || row.verdict === "manual") chosen.set(row.id, row.stamp);
    }
    if (chosen.size > 1000 || ++pages > 30) throw Error("筛选范围过大，请缩小范围后批量处理。");
    cursor = response.next_cursor;
  } while (cursor);
  if (id === view.run) {
    view.marked = chosen;
    await findings();
  }
}, event.currentTarget));
byId("first-page").addEventListener("click", () => {
  if (!view.cursorStack.length) return;
  view.cursor = null;
  view.cursorStack = [];
  run(findings);
});
byId("prev-page").addEventListener("click", () => {
  if (!view.cursorStack.length) return;
  view.cursor = view.cursorStack.pop();
  run(findings);
});
byId("next-page").addEventListener("click", () => {
  if (view.nextCursor) {
    view.cursorStack.push(view.cursor);
    view.cursor = view.nextCursor;
    run(findings);
  }
});
byId("close-modal").addEventListener("click", () => byId("modal").close());
byId("batch-review").addEventListener("click", () => run(async () => {
  if (!view.marked.size) throw Error("请先选择需复核的行。");
  const rid = view.run;
  const entries = [...view.marked].map(([id,expected]) => ({id,expected}));
  modal("批量复核", el("p", "已固定 " + entries.length + " 个结果。"), reviewForm(reviewChoices, async input => {
    const preview = await post("/scans/" + rid + "/review-batches/preview", {...input,entries});
    confirmPreview("批量复核预览", "review-batches", preview, rid);
  }));
}));
byId("export-review").addEventListener("click", () => run(async () => {
  const id = view.run;
  const data = await post("/scans/" + id + "/review-exports",
    view.marked.size ? {results:[...view.marked.keys()]} : {}, {download:true});
  download(data, "review-" + id.slice(0,8) + ".xlsx");
}));
byId("import-review").addEventListener("change", event => run(async () => {
  const file = event.target.files[0], rid = view.run;
  if (!file) return;
  event.target.value = "";
  const preview = await post("/scans/" + rid + "/review-imports", upload(file));
  confirmPreview("复核表导入预览", "review-imports", preview, rid);
}));
byId("inherit-review").addEventListener("click", () => run(async () => {
  const id = view.run, records = await api("/scans");
  const eligible = records.filter(r => r.id !== id && ["completed","partial"].includes(r.state));
  if (!eligible.length) throw Error("没有可作为来源的历史扫描。");
  const select = el("select");
  for (const r of eligible) select.append(new Option(dateTime(r.created) + " · " + r.id.slice(0,8), r.id));
  modal("指定历史扫描", field("历史记录",select), action("预览继承", async () => {
    const preview = await post("/scans/" + id + "/inheritance", {source_scan_id:select.value});
    confirmPreview("历史继承预览", "inheritance", preview, id);
  }, "primary"));
}));
// Poll only while the selected scan is active and a detail dialog is closed.
setInterval(() => {
  if (view.user && view.page === "results" && view.run && !byId("modal").open && isActive(view.runState)) run(findings);
}, 3500);
api("/session").then(sessionOpened).catch(showLogin);
