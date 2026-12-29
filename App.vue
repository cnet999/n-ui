<script setup lang="ts">
import { ref, computed, watch, onMounted, onUnmounted } from "vue";
import {
  LayoutDashboard,
  Globe2,
  Users,
  ShieldCheck,
  Cpu,
  Settings,
  LogOut,
  RefreshCw,
  ArrowRight,
  Plus,
  Trash2,
  Download,
  Upload,
  Shuffle,
  Check,
  Server,
  Activity,
  KeyRound,
  ChevronRight,
  Eye,
  EyeOff,
  Copy,
  Play,
  Square,
  Lock,
  QrCode,
  ShieldAlert,
  History,
  X,
  Sun,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  RotateCcw,
} from "lucide-vue-next";

type User = {
  ID?: string;
  Name: string;
  Password: string;
  Remark?: string;
  Enabled: boolean;
  Expires: string;
};

type TaskStatus = {
  id: string;
  op: string;
  running: boolean;
  done: boolean;
  error?: string;
  result?: any;
  message?: string;
  started?: string;
};

type ExportData = {
  accountName: string;
  listen: string;
  proxy: string;
  uri: string;
  qr: string[] | null;
  qrError?: string;
  proto: "https" | "quic";
  quic: boolean;
};

type AuditEntry = {
  time: string;
  ip: string;
  action: string;
  ok: boolean;
  detail: string;
};

type ThemeMode = "auto" | "light" | "dark";

const tabs = ["概览", "代理与账号", "网站部署", "证书管理", "核心管理", "面板设置"];
const icons = [LayoutDashboard, Users, Globe2, ShieldCheck, Cpu, Settings];
const plainRemote =
  location.protocol === "http:" &&
  !["127.0.0.1", "localhost", "[::1]"].includes(location.hostname);

const page = ref(0),
  password = ref(""),
  loginPwdShown = ref(false),
  totpCode = ref(""),
  needTotp = ref(false),
  state = ref<any>(),
  c = ref<any>({}),
  busy = ref(""),
  notice = ref(""),
  failed = ref(false),
  task = ref<TaskStatus | null>(null);

// MaoFan-inspired theme system: auto-follow system light/dark, collapsible mini-rail, login gradient preset
const themeMode = ref<ThemeMode>("auto");
const isDark = ref(false);
const sidebarCollapsed = ref(false);
const loginGrad = ref(0);

function getSysDark(): boolean {
  try {
    return !!window.matchMedia?.("(prefers-color-scheme: dark)").matches;
  } catch {
    return false;
  }
}

function applyThemeMode(mode: ThemeMode) {
  const norm: ThemeMode = mode === "light" || mode === "dark" ? mode : "auto";
  themeMode.value = norm;
  const dark = norm === "dark" ? true : norm === "light" ? false : getSysDark();
  isDark.value = dark;
  document.documentElement.setAttribute("data-darkmode", String(dark));
  document.documentElement.setAttribute("data-theme-mode", norm);
}

function chooseTheme(wantDark: boolean) {
  const sysDark = getSysDark();
  const next: ThemeMode =
    wantDark === sysDark ? "auto" : wantDark ? "dark" : "light";
  applyThemeMode(next);
  try {
    if (next === "auto") localStorage.removeItem("nui-theme-mode");
    else localStorage.setItem("nui-theme-mode", next);
  } catch {}
}

const themeTitle = computed(() => {
  const label = isDark.value ? "深色模式" : "浅色模式";
  if (themeMode.value === "auto") return `${label}（跟随系统）`;
  const sysLabel = getSysDark() ? "深色" : "浅色";
  return `${label}（手动，点${sysLabel}恢复跟随系统）`;
});

function toggleSidebar() {
  sidebarCollapsed.value = !sidebarCollapsed.value;
  if (sidebarCollapsed.value) {
    document.documentElement.setAttribute("data-sidebar", "collapsed");
  } else {
    document.documentElement.removeAttribute("data-sidebar");
  }
  try {
    localStorage.setItem(
      "nui-sidebar",
      sidebarCollapsed.value ? "collapsed" : "expanded",
    );
  } catch {}
}

function cycleGradient() {
  loginGrad.value = (loginGrad.value + 1) % 4;
  try {
    localStorage.setItem("nui-login-grad", String(loginGrad.value));
  } catch {}
}

let sysDarkQuery: MediaQueryList | null = null;
const onSysThemeChange = () => {
  if (themeMode.value === "auto") applyThemeMode("auto");
};
const onVisChange = () => {
  if (!document.hidden) onSysThemeChange();
};

const currentPwd = ref(""),
  nextPwd = ref(""),
  confirmPwd = ref(""),
  panelPathInput = ref(""),
  totpSetup = ref<{ secret: string; uri: string; qr: string[] } | null>(null),
  totpEnableCode = ref(""),
  totpDisablePwd = ref(""),
  totpDisableCode = ref(""),
  backupFile = ref<File>(),
  backupInput = ref<HTMLInputElement>(),
  audits = ref<AuditEntry[]>([]);

const editorRevision = ref('');
const editorBaseline = ref('');
const subscription = ref<{id: string; url: string} | null>(null);
const exportBox = ref<ExportData | null>(null);

const provider = ref("cf"),
  extra = ref(""),
  mail = ref(""),
  wild = ref(false),
  keys = ref<Record<string, string>>({});

const providers: Record<string, string[]> = {
  cf: ["Cloudflare", "CF_Token", "CF_Account_ID"],
  ali: ["阿里云", "Ali_Key", "Ali_Secret"],
  dp: ["DNSPod", "DP_Id", "DP_Key"],
  huaweicloud: [
    "华为云",
    "HUAWEICLOUD_Username",
    "HUAWEICLOUD_Password",
    "HUAWEICLOUD_DomainName",
    "HUAWEICLOUD_Region",
  ],
  other: ["通用扩展"],
};

const cert = ref<File>(),
  key = ref<File>(),
  certInput = ref<HTMLInputElement>(),
  keyInput = ref<HTMLInputElement>(),
  bin = ref<File>(),
  sha = ref(""),
  versions = ref<string[]>([]),
  tag = ref("");

const shown = ref<Record<string, boolean>>({});
const rowKeys = new WeakMap<object, string>();
let rowSeq = 0;
function rowKey(a: User) {
  if (a.ID) return a.ID;
  let k = rowKeys.get(a);
  if (!k) {
    k = "row-" + ++rowSeq;
    rowKeys.set(a, k);
  }
  return k;
}

let pollTimer: ReturnType<typeof setTimeout> | null = null;
function stopPoll() {
  if (pollTimer !== null) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
}

const dirty = computed(
  () =>
    state.value &&
    (!!state.value.draft ||
      JSON.stringify(c.value) !== editorBaseline.value ||
      c.value.Accounts?.some((a: User) => !a.ID)),
);
const active = (a: User) =>
  a.Enabled && (!a.Expires || Date.parse(a.Expires) > Date.now());
const activeCount = computed(() =>
  Array.isArray(state.value?.config?.Accounts)
    ? state.value.config.Accounts.filter(active).length
    : 0,
);
const totalCount = computed(() =>
  Array.isArray(state.value?.config?.Accounts)
    ? state.value.config.Accounts.length
    : 0,
);
const days = computed(() => {
  if (!state.value?.expiry) return NaN;
  return Math.floor((Date.parse(state.value.expiry) - Date.now()) / 86400000);
});
const certBadgeClass = computed(() => {
  if (!state.value?.expiry) return "muted";
  if (!Number.isNaN(days.value) && days.value <= 14) return "danger";
  if (!Number.isNaN(days.value) && days.value <= 30) return "warn";
  return "ok";
});
const coreStatusClass = computed(() => {
  if (state.value?.running) return "ok";
  if (state.value?.version) return "warn";
  return "danger";
});
const coreStatusText = computed(() => {
  if (state.value?.running) return "运行中";
  if (state.value?.version) return "已停止";
  return "未安装";
});
const file = (e: Event) => (e.target as HTMLInputElement).files?.[0];

function qrRects(rows: string[]) {
  const out: { x: number; y: number }[] = [];
  for (let y = 0; y < rows.length; y++) {
    const row = rows[y];
    for (let x = 0; x < row.length; x++) {
      if (row[x] === "1") out.push({ x: x + 4, y: y + 4 });
    }
  }
  return out;
}

async function api(op: string, body: any = {}) {
  const r = await fetch("./api/" + op, {
    method: "POST",
    headers: { "X-Navie": "1" },
    body: body instanceof File ? body : JSON.stringify(body),
  });
  if (r.status === 401) {
    stopPoll();
    state.value = null;
  }
  if (!r.ok) throw Error(await r.text());
  return r.json();
}

async function job(label: string, fn: () => Promise<any>, msg = "") {
  if (busy.value) return;
  busy.value = label;
  notice.value = "";
  failed.value = false;
  try {
    const out = await fn();
    if (typeof out === "string" && out) {
      notice.value = out;
    } else if (msg) {
      notice.value = msg;
    }
  } catch (e: any) {
    notice.value = e.message;
    failed.value = true;
  } finally {
    busy.value = "";
  }
}

function schedulePoll(watchedId: string) {
  stopPoll();
  pollTimer = setTimeout(async () => {
    pollTimer = null;
    if (!state.value) return;
    try {
      const t: TaskStatus | null = await api("task");
      task.value = t;
      if (!t || t.id !== watchedId) return;
      if (t.running) {
        schedulePoll(watchedId);
        return;
      }
      if (t.error) {
        failed.value = true;
        notice.value = t.error;
        return;
      }
      failed.value = false;
      if (t.op === "dns" && t.result) {
        c.value.Chain = t.result.Chain;
        c.value.Key = t.result.Key;
        c.value.Cert = "file";
        keys.value = {};
        notice.value = "证书已签发就绪，请点击「保存并应用」";
      } else if (t.op === "install") {
        state.value = await api("state");
        notice.value = "核心已安装";
      } else {
        notice.value = "后台任务已完成";
      }
    } catch (e: any) {
      failed.value = true;
      notice.value = e.message;
    }
  }, 1500);
}

async function loadAudit() {
  try {
    audits.value = (await api("audit")) || [];
  } catch {}
}

async function syncMeta() {
  state.value = await api("state");
  panelPathInput.value = state.value.panelPath || "/";
  task.value = state.value.task || null;
  if (task.value?.running) {
    schedulePoll(task.value.id);
  }
}

async function load() {
  await syncMeta();
  const src = state.value.draft || state.value.config;
  editorRevision.value = state.value.revision;
  subscription.value = null;
  c.value = structuredClone(JSON.parse(JSON.stringify(src)));
  if (!Array.isArray(c.value.Accounts)) c.value.Accounts = [];
  editorBaseline.value = JSON.stringify(c.value);
  if (page.value === 5) {
    await loadAudit();
  }
}

function discardDraft() {
  if (!confirm("确认放弃待应用草稿并恢复显示当前线上配置？")) return;
  job(
    "放弃草稿",
    async () => {
      await api("draft/discard", {Revision: editorRevision.value});
      await load();
    },
    "已放弃草稿，当前线上配置未受影响",
  );
}

watch(page, (p) => {
  if (p === 5 && state.value) loadAudit();
});

function refresh() {
  if (!dirty.value || confirm("放弃未应用的更改？")) job("刷新", load);
}

onMounted(async () => {
  try {
    const savedMode = localStorage.getItem("nui-theme-mode") as ThemeMode | null;
    applyThemeMode(savedMode || "auto");
    sidebarCollapsed.value = localStorage.getItem("nui-sidebar") === "collapsed";
    if (sidebarCollapsed.value) {
      document.documentElement.setAttribute("data-sidebar", "collapsed");
    }
    const savedGrad = Number(localStorage.getItem("nui-login-grad"));
    if (Number.isInteger(savedGrad) && savedGrad >= 0 && savedGrad < 4) {
      loginGrad.value = savedGrad;
    }
  } catch {
    applyThemeMode("auto");
  }
  sysDarkQuery = window.matchMedia?.("(prefers-color-scheme: dark)") || null;
  sysDarkQuery?.addEventListener?.("change", onSysThemeChange);
  document.addEventListener("visibilitychange", onVisChange);
  window.addEventListener("focus", onSysThemeChange);
  try {
    await load();
  } catch {}
});

onUnmounted(() => {
  stopPoll();
  sysDarkQuery?.removeEventListener?.("change", onSysThemeChange);
  document.removeEventListener("visibilitychange", onVisChange);
  window.removeEventListener("focus", onSysThemeChange);
});

function login() {
  job("登录", async () => {
    const res = await api("login", {
      Password: password.value,
      Code: totpCode.value.trim(),
    });
    if (res && typeof res === "object" && res.needTotp) {
      needTotp.value = true;
      return "请输入验证器中的 6 位两步验证码";
    }
    password.value = "";
    loginPwdShown.value = false;
    totpCode.value = "";
    needTotp.value = false;
    await load();
  });
}

function logout() {
  job("退出", async () => {
    stopPoll();
    await api("logout");
    location.reload();
  });
}

function updatePassword() {
  job(
    "修改口令",
    async () => {
      if (nextPwd.value.length < 12 || nextPwd.value.length > 72) {
        throw Error("新口令须为 12–72 位");
      }
      if (nextPwd.value !== confirmPwd.value) {
        throw Error("两次输入的新口令不一致");
      }
      await api("password", {
        Current: currentPwd.value,
        Next: nextPwd.value,
      });
      currentPwd.value = "";
      nextPwd.value = "";
      confirmPwd.value = "";
      await loadAudit();
    },
    "管理员口令已更新，其他登录会话已注销",
  );
}

function savePanelPath() {
  let target = panelPathInput.value.trim();
  if (!target || target === "/") {
    target = "/";
  } else {
    if (!target.startsWith("/")) target = "/" + target;
    if (!target.endsWith("/")) target += "/";
  }
  if (
    target !== location.pathname &&
    JSON.stringify(c.value) !== editorBaseline.value &&
    !confirm("切换面板路径将刷新页面，未保存的代理配置修改将会丢失，是否继续？")
  ) {
    return;
  }
  job("更新面板路径", async () => {
    const res = await api("settings/path", { Path: panelPathInput.value });
    const next = res.panelPath || "/";
    if (location.pathname !== next) {
      location.assign(next);
      return "路径已更新，正在跳转到新地址…";
    }
    await syncMeta();
    await loadAudit();
    return "面板路径已更新为 " + next;
  });
}

function startTOTPSetup() {
  job("生成两步验证二维码", async () => {
    totpSetup.value = await api("totp/setup");
    totpEnableCode.value = "";
  });
}

function confirmEnableTOTP() {
  job(
    "启用两步验证",
    async () => {
      await api("totp/enable", { Code: totpEnableCode.value.trim() });
      totpSetup.value = null;
      totpEnableCode.value = "";
      await syncMeta();
      await loadAudit();
    },
    "两步验证已开启，下次登录需输入 6 位动态码",
  );
}

function disableTOTP() {
  job(
    "关闭两步验证",
    async () => {
      await api("totp/disable", {
        Password: totpDisablePwd.value,
        Code: totpDisableCode.value.trim(),
      });
      totpDisablePwd.value = "";
      totpDisableCode.value = "";
      await syncMeta();
      await loadAudit();
    },
    "两步验证已关闭",
  );
}

function downloadBackup() {
  job(
    "导出备份",
    async () => {
      const data = await api("backup");
      const link = document.createElement("a");
      link.href = URL.createObjectURL(
        new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
      );
      const day = new Date().toISOString().slice(0, 10).replace(/-/g, "");
      link.download = `navie-backup-${day}.json`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      await loadAudit();
    },
    "配置备份已下载（包含代理账号口令，不含面板管理员密码）",
  );
}

function restoreFromBackup() {
  if (!backupFile.value) return;
  const msg = dirty.value
    ? "当前有未保存的代理配置修改，恢复备份将覆盖编辑器内容，是否继续？"
    : "恢复将导入备份配置（缺失本地文件时仅保存为草稿，不影响线上运行），是否继续？";
  if (!confirm(msg)) return;
  job("恢复配置", async () => {
    const res = await api("restore", backupFile.value!);
    backupFile.value = undefined;
    if (backupInput.value) backupInput.value.value = "";
    const next = res.panelPath || "/";
    if (location.pathname !== next) {
      location.assign(next);
      return "备份已恢复，正在跳转到面板路径 " + next;
    }
    await load();
    await loadAudit();
    if (Array.isArray(res.notes) && res.notes.length) {
      return (
        (res.draft ? "已保存为草稿（线上未变更）：" : "已恢复配置：") +
        res.notes.join("；")
      );
    }
    return res.applied ? "配置备份已恢复并生效" : "配置备份已恢复";
  });
}

function apply() {
  const port = Number(c.value.Port);
  if (!Number.isInteger(port) || port < 1 || port > 65535 || port === 80) {
    failed.value = true;
    notice.value = "请输入 1–65535 之间且不为 80 的有效 HTTPS 端口";
    return;
  }
  c.value.Port = port;
  c.value.Domain = (c.value.Domain || "").trim().toLowerCase();
  if (
    c.value.Port === 443 &&
    !state.value.running &&
    !confirm("确认原站已迁移或 443 可用？面板不会停止原站。")
  )
    return;
  job(
    "校验并应用",
    async () => {
      const res = await api("apply", {
        Config: c.value,
        Revision: editorRevision.value,
      });
      exportBox.value = null;
      if (res && typeof res === "object" && "panelPath" in res && (res.panelPath || "/") !== location.pathname) {
        location.assign(res.panelPath || "/");
        return;
      }
      await load();
      if (res && typeof res === "object" && res.warning) {
        return res.warning;
      }
    },
    "配置已生效，服务检查通过",
  );
}

function random() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
}

function add() {
  const u: User = {
    ID: random().slice(0, 16),
    Name: "",
    Password: random(),
    Remark: "",
    Enabled: true,
    Expires: "",
  };
  c.value.Accounts.push(u);
  shown.value[rowKey(u)] = true;
}

async function copyText(text: string, label = "已复制") {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    failed.value = false;
    notice.value = label;
  } catch {
    failed.value = true;
    notice.value = "复制失败，请手动选中复制";
  }
}

function manageSubscription(a: User, rotate = false) {
  if (!a.ID) return;
  let origin = location.origin;
  if (location.protocol !== 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname)) {
    const external = prompt('请输入客户端可以访问的面板 HTTPS 地址（含外部端口）', '');
    if (!external) return;
    try {
      const parsed = new URL(external);
      if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) throw new Error();
      origin = parsed.origin;
    } catch {
      failed.value = true;
      notice.value = '请输入完整 HTTPS 地址，例如 https://panel.example.org:8888';
      return;
    }
  }
  if (rotate && !confirm('重置此账号的订阅链接？旧链接会立即失效，已下载的节点仍使用当前账号口令。')) return;
  job(rotate ? '重置订阅链接' : '复制 Clash 订阅', async () => {
    const path = await api('subscription/' + (rotate ? 'reset' : 'get') + '?id=' + encodeURIComponent(a.ID!));
    subscription.value = {id:a.ID!, url:new URL(path, origin).href};
    await copyText(subscription.value.url, rotate ? '已重置并复制新订阅链接' : '已复制 Clash 订阅链接');
  });
}

function openExport(a: User, proto: "https" | "quic" = "https") {
  job("生成配置", async () => {
    const data = await api(
      "export?name=" +
        encodeURIComponent(a.Name) +
        "&proto=" +
        encodeURIComponent(proto),
    );
    exportBox.value = { accountName: a.Name, ...data };
  });
}

function downloadExportJSON() {
  if (!exportBox.value) return;
  const payload = {
    listen: exportBox.value.listen,
    proxy: exportBox.value.proxy,
  };
  const link = document.createElement("a");
  link.href = URL.createObjectURL(
    new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" }),
  );
  link.download = `${exportBox.value.accountName}-${exportBox.value.proto}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  failed.value = false;
  notice.value = "配置包含账号口令，请妥善保管";
}

function local(t: string) {
  if (!t) return "";
  const d = new Date(t);
  if (Number.isNaN(+d)) return "";
  return new Date(+d - d.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}

function time(e: Event) {
  const s = (e.target as HTMLInputElement).value;
  return s ? new Date(s).toISOString() : "";
}

function zip(e: Event) {
  const input = e.target as HTMLInputElement;
  const f = file(e);
  if (!f) return;
  const isHTML = /\.(html?|xhtml)$/i.test(f.name) || f.type === "text/html";
  job(
    isHTML ? "上传网页" : "解压",
    async () => {
      try {
        c.value.Bundle = await api(isHTML ? "bundle?type=html" : "bundle", f);
      } catch (err) {
        input.value = "";
        throw err;
      }
      return `已暂存 ${f.name}，请保存并应用`;
    },
    "",
  );
}

function requestCert(dns: boolean) {
  job(
    dns ? "提交 DNS 签发" : "证书校验中",
    async () => {
      const dom = (c.value.Domain || "").trim().toLowerCase();
      c.value.Domain = dom;
      if (!dom) throw Error("请先在「代理与账号」中填写域名");
      if (dns) {
        let creds: Record<string, string> = keys.value;
        if (provider.value === "other") {
          const raw = (keys.value.JSON || "").trim();
          if (!raw) throw Error("请填写凭据 JSON 对象");
          let parsed: any;
          try {
            parsed = JSON.parse(raw);
          } catch {
            throw Error("凭据 JSON 格式无效");
          }
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            throw Error("凭据 JSON 必须为键值对对象");
          }
          creds = parsed;
        }
        const t: TaskStatus = await api("dns", {
          Domain: dom,
          Email: mail.value.trim(),
          Provider:
            provider.value === "other" ? extra.value.trim() : provider.value,
          Wildcard: wild.value,
          Credentials: creds,
        });
        task.value = t;
        schedulePoll(t.id);
        return "DNS 证书签发已在后台启动，可继续浏览页面";
      }
      const v = await api("cert", {
        Domain: dom,
        Chain: await cert.value?.text(),
        Key: await key.value?.text(),
      });
      c.value.Chain = v.Chain;
      c.value.Key = v.Key;
      c.value.Cert = "file";
      cert.value = undefined;
      key.value = undefined;
      if (certInput.value) certInput.value.value = "";
      if (keyInput.value) keyInput.value.value = "";
      return "证书已就绪，请保存并应用";
    },
    "",
  );
}

function fetchReleases() {
  job("获取版本", async () => {
    const list = (await api("releases")) || [];
    versions.value = list;
    tag.value = list[0] || "";
    if (!list.length) return "未获取到兼容的上游版本";
  });
}

function install(custom: boolean) {
  if (!confirm("安装将替换可执行文件。请确认信任该来源。已有连接可能中断。"))
    return;
  job("提交安装任务", async () => {
    const t: TaskStatus = await api(
      "install?tag=" +
        (custom
          ? "custom&sha=" + encodeURIComponent(sha.value.trim())
          : encodeURIComponent(tag.value.trim())),
      custom ? bin.value : {},
    );
    task.value = t;
    schedulePoll(t.id);
    return "核心安装已在后台启动，请稍候查看进度";
  });
}

function coreAction(op: "start" | "stop" | "restart", label: string) {
  job(
    label,
    async () => {
      await api(op);
      state.value = await api("state");
    },
    `核心已${label}`,
  );
}
</script>
<template>
  <div v-if="!state" class="entry" :data-gradient="loginGrad">
    <div class="login-bg" aria-hidden="true">
      <div class="login-gradient"></div>
      <div class="login-orb orb-1"></div>
      <div class="login-orb orb-2"></div>
    </div>
    <form @submit.prevent="login" class="card login-card">
      <div class="login-head">
        <div class="login-brand">
          <div class="brand-wordmark">
            <span class="brand-name">n-ui</span>
            <span class="brand-pill" aria-hidden="true"><i>N</i></span>
          </div>
          <span class="login-sub">navie · 现代极简管理面板</span>
        </div>
        <div class="mode-switch" role="group" aria-label="深浅色切换" :title="themeTitle">
          <button
            type="button"
            class="mode-btn"
            :class="{ 'is-active': !isDark }"
            :aria-pressed="!isDark"
            title="浅色模式"
            aria-label="浅色模式"
            @click="chooseTheme(false)"
          >
            <Sun />
          </button>
          <button
            type="button"
            class="mode-btn"
            :class="{ 'is-active': isDark }"
            :aria-pressed="isDark"
            title="深色模式"
            aria-label="深色模式"
            @click="chooseTheme(true)"
          >
            <Moon />
          </button>
        </div>
      </div>

      <div v-if="plainRemote" class="login-alert bad" role="alert">
        <ShieldAlert />
        <span>当前使用明文 HTTP，仅建议在隔离内网登录，公网请改用 HTTPS。</span>
      </div>

      <div v-if="notice" class="login-alert" :class="{ bad: failed }" role="status">
        <span>{{ notice }}</span>
      </div>

      <div class="login-fields">
        <div class="field-group">
          <label class="field-label" for="login-pwd">管理员口令</label>
          <div class="input-box">
            <Lock class="input-ico" aria-hidden="true" />
            <input
              id="login-pwd"
              :type="loginPwdShown ? 'text' : 'password'"
              autocomplete="current-password"
              v-model="password"
              placeholder="请输入本机安装时设置的管理员口令"
              autofocus
              required
            />
            <button
              type="button"
              class="pwd-eye"
              :title="loginPwdShown ? '隐藏口令' : '显示口令'"
              :aria-label="loginPwdShown ? '隐藏口令' : '显示口令'"
              @click="loginPwdShown = !loginPwdShown"
            >
              <EyeOff v-if="loginPwdShown" /><Eye v-else />
            </button>
          </div>
        </div>

        <div v-if="needTotp" class="field-group">
          <label class="field-label" for="login-totp">两步验证码（6 位数字）</label>
          <div class="input-box">
            <ShieldCheck class="input-ico" aria-hidden="true" />
            <input
              id="login-totp"
              type="text"
              inputmode="numeric"
              autocomplete="one-time-code"
              maxlength="6"
              v-model="totpCode"
              placeholder="000000"
              required
            />
          </div>
        </div>

        <button class="primary login-submit" :disabled="!!busy">
          {{ busy || "登录" }}<ArrowRight aria-hidden="true" />
        </button>
      </div>
    </form>

    <div class="login-bar">
      <span class="login-credit">n-ui · 代理与站点管理</span>
      <button type="button" class="bg-pill" @click="cycleGradient">
        <Shuffle aria-hidden="true" /><span>换个背景</span>
      </button>
    </div>
  </div>

  <div class="shell" v-else>
    <aside>
      <div class="aside-top">
        <div class="brand" :title="sidebarCollapsed ? 'n-ui' : undefined">
          <div class="brand-wordmark">
            <span class="brand-name">n-ui</span>
            <span class="brand-pill" aria-hidden="true"><i>N</i></span>
          </div>
        </div>
      </div>

      <nav aria-label="主导航">
        <button
          v-for="(t, i) in tabs"
          :key="t"
          :class="{ chosen: page === i }"
          :title="t"
          @click="page = i"
        >
          <component :is="icons[i]" aria-hidden="true" />
          <span class="nav-label">{{ t }}</span>
        </button>
      </nav>

      <footer class="sidebar-foot">
        <div class="foot-controls">
          <div
            class="mode-switch desktop-mode"
            role="group"
            aria-label="深浅色切换"
            :title="themeTitle"
            @click="sidebarCollapsed && chooseTheme(!isDark)"
          >
            <button
              type="button"
              class="mode-btn"
              :class="{ 'is-active': !isDark }"
              :aria-pressed="!isDark"
              title="浅色模式"
              aria-label="浅色模式"
              @click.stop="chooseTheme(false)"
            >
              <Sun />
            </button>
            <button
              type="button"
              class="mode-btn"
              :class="{ 'is-active': isDark }"
              :aria-pressed="isDark"
              title="深色模式"
              aria-label="深色模式"
              @click.stop="chooseTheme(true)"
            >
              <Moon />
            </button>
          </div>
          <button
            type="button"
            class="collapse-btn"
            :title="sidebarCollapsed ? '展开侧边栏' : '折叠侧边栏'"
            :aria-label="sidebarCollapsed ? '展开侧边栏' : '折叠侧边栏'"
            :aria-expanded="!sidebarCollapsed"
            @click="toggleSidebar"
          >
            <PanelLeftOpen v-if="sidebarCollapsed" /><PanelLeftClose v-else />
          </button>
        </div>
        <button class="logout-btn" title="退出登录" @click="logout">
          <LogOut aria-hidden="true" /><span class="nav-label">退出登录</span>
        </button>
      </footer>
    </aside>

    <main>
      <header class="page-head">
        <div class="head-title">
          <h1>{{ tabs[page] }}</h1>
          <span class="mode-pill">{{ state.accessMode }}</span>
          <span v-if="dirty" class="dirty-pill">有未应用修改</span>
        </div>
        <div class="row head-actions">
          <button type="button" @click="refresh" title="刷新">
            <RefreshCw aria-hidden="true" />
          </button>
          <button
            type="button"
            class="primary"
            :disabled="!!busy || (!dirty && state.running)"
            @click="apply"
          >
            <Check aria-hidden="true" />{{ dirty ? "保存并应用" : "应用配置" }}
          </button>
        </div>
      </header>

      <div v-if="state.draft" class="note draft" role="status">
        <div class="line">
          <div>
            <strong>存在待补全的恢复草稿（当前线上配置未变更）</strong>
            <div v-for="(n, idx) in state.draftNotes || []" :key="idx">
              · {{ n }}
            </div>
          </div>
          <button type="button" class="danger-btn" @click="discardDraft">
            放弃草稿
          </button>
        </div>
      </div>

      <div v-if="task?.running" class="note pending" role="status">
        后台任务（{{ task.op === "dns" ? "DNS 签发" : "核心安装" }}）：{{
          task.message || "执行中…"
        }}
      </div>

      <div
        v-if="busy || notice"
        class="note"
        :class="{ bad: failed }"
        role="status"
      >
        {{ busy ? busy + "…" : notice }}
      </div>

      <fieldset :disabled="!!busy">
        <template v-if="page === 0">
          <div class="status-bar" :class="'is-' + coreStatusClass">
            <span class="status-item">
              <span class="pulse-dot" :class="'is-' + coreStatusClass"></span>
              <strong>{{
                state.running
                  ? "服务正常"
                  : state.version
                    ? "核心未运行"
                    : "核心未安装"
              }}</strong>
            </span>
            <span class="status-sep" aria-hidden="true"></span>
            <span class="status-item">
              <Server class="s-ico" aria-hidden="true" />
              {{
                state.config.Domain
                  ? state.config.Domain + ":" + state.config.Port
                  : "尚未配置域名"
              }}
            </span>
            <span class="status-sep" aria-hidden="true"></span>
            <span class="status-item">
              <Users class="s-ico" aria-hidden="true" />
              {{ activeCount }} 个有效账号
            </span>
            <span class="status-sep" aria-hidden="true"></span>
            <span class="status-item">
              <Activity class="s-ico" aria-hidden="true" />
              已运行 {{ state.uptime }}
            </span>
          </div>

          <section class="hero">
            <svg
              viewBox="0 0 500 230"
              preserveAspectRatio="none"
              aria-hidden="true"
            >
              <path
                v-for="n in 24"
                :key="n"
                :d="
                  'M0 ' +
                  (215 + n * 4) +
                  ' Q140 ' +
                  (230 - n * 8) +
                  ' 250 ' +
                  (120 + n * 5) +
                  ' T520 ' +
                  (50 + n * 8)
                "
                fill="none"
                stroke="currentColor"
              />
            </svg>
            <div class="hero-top">
              <small>PROXY GATEWAY</small>
              <span class="badge-sm" :class="coreStatusClass">{{
                coreStatusText
              }}</span>
            </div>
            <h2>
              {{
                state.running
                  ? "代理核心运行中"
                  : state.version
                    ? "核心已安装，服务未运行"
                    : "尚未安装代理核心"
              }}
            </h2>
            <p>
              {{
                state.config.Domain
                  ? state.config.Domain +
                    ":" +
                    state.config.Port +
                    (state.config.QUIC ? " · HTTP/3 (QUIC)" : " · HTTP/2")
                  : "安装核心后，设置域名、代理账号和网站。"
              }}
            </p>
            <button
              type="button"
              class="primary"
              @click="page = state.version ? 1 : 4"
            >
              {{ state.version ? "配置代理" : "安装核心"
              }}<ArrowRight aria-hidden="true" />
            </button>
          </section>

          <div class="grid">
            <div class="card kpi">
              <div class="kpi-head">
                <Activity class="kpi-ico accent" aria-hidden="true" />
                <span class="kpi-title">面板运行时间</span>
                <span class="kpi-sub">在线</span>
              </div>
              <div class="kpi-val">
                <strong class="kpi-num accent">{{ state.uptime }}</strong>
              </div>
              <p class="kpi-note">管理面板持续运行时长</p>
            </div>

            <div class="card kpi">
              <div class="kpi-head">
                <Users class="kpi-ico warm" aria-hidden="true" />
                <span class="kpi-title">有效账号</span>
                <span class="kpi-sub">单站多账号</span>
              </div>
              <div class="kpi-val">
                <strong class="kpi-num warm">{{ activeCount }}</strong>
                <span class="kpi-unit">/ {{ totalCount }} 个</span>
              </div>
              <p class="kpi-note">当前启用且未过期账号数</p>
            </div>

            <div class="card kpi">
              <div class="kpi-head">
                <ShieldCheck class="kpi-ico" aria-hidden="true" />
                <span class="kpi-title">证书到期</span>
                <span class="kpi-sub">TLS</span>
              </div>
              <div class="kpi-val">
                <strong
                  class="badge-lg"
                  :class="[
                    certBadgeClass,
                    { bad: !Number.isNaN(days) && days <= 30 },
                  ]"
                >
                  {{ state.expiry || "未检测到" }}
                </strong>
              </div>
              <p class="kpi-note">
                {{
                  !Number.isNaN(days)
                    ? days > 0
                      ? `剩余 ${days} 天`
                      : "证书已过期"
                    : "配置域名并应用后自动检测"
                }}
              </p>
            </div>

            <div class="card kpi">
              <div class="kpi-head">
                <Cpu class="kpi-ico" aria-hidden="true" />
                <span class="kpi-title">协议与核心</span>
                <span class="kpi-sub">{{
                  state.config.QUIC ? "H3 / H2" : "H2"
                }}</span>
              </div>
              <div class="kpi-val">
                <strong class="badge-lg" :class="coreStatusClass">{{
                  coreStatusText
                }}</strong>
              </div>
              <p class="kpi-note">
                {{ state.version || "尚未安装核心可执行文件" }}
              </p>
            </div>
          </div>

          <section>
            <div class="card-head">
              <h3><Server aria-hidden="true" />服务信息</h3>
              <span
                class="badge-sm"
                :class="state.config.QUIC ? 'info' : 'muted'"
              >
                {{ state.config.QUIC ? "HTTP/3 (QUIC)" : "HTTP/2" }}
              </span>
            </div>
            <div class="line">
              <span>面板版本</span>
              <span class="kv-val">{{ state.panelVersion }}</span>
            </div>
            <div class="line">
              <span>核心版本</span>
              <span class="kv-val">{{ state.version || "未安装" }}</span>
            </div>
            <div class="line">
              <span>面板路径</span>
              <code>{{ state.panelPath || "/" }}</code>
            </div>
            <div class="line">
              <span>两步验证</span>
              <b :class="state.totpEnabled ? 'ok-tag' : 'muted-tag'">{{
                state.totpEnabled ? "已开启" : "未开启"
              }}</b>
            </div>
            <div class="line">
              <span>TCP 端口</span>
              <div class="row">
                <b
                  v-for="(ok, p) in state.ports"
                  :key="'tcp-' + p"
                  :class="ok ? 'ok-tag' : 'bad-tag'"
                  >{{ p }} {{ ok ? "可用" : "已占用" }}</b
                >
              </div>
            </div>
            <div class="line">
              <span>UDP 端口 (QUIC)</span>
              <div class="row">
                <b
                  v-for="(ok, p) in state.udpPorts"
                  :key="'udp-' + p"
                  :class="ok ? 'ok-tag' : 'bad-tag'"
                  >{{ p }} {{ ok ? "可用" : "已占用" }}</b
                >
              </div>
            </div>
            <div class="line">
              <span>最近操作</span>
              <span class="kv-val muted">{{ state.last || "暂无操作" }}</span>
            </div>
          </section>
        </template>

        <template v-if="page === 1">
          <section>
            <div class="card-head">
              <h3><Server aria-hidden="true" />代理入口</h3>
              <span class="badge-sm info">单站多账号</span>
            </div>
            <div class="pair">
              <label
                >服务域名<input
                  v-model.trim="c.Domain"
                  placeholder="site.example.com"
              /></label>
              <label
                >HTTPS 端口<input
                  type="number"
                  min="1"
                  max="65535"
                  v-model.number="c.Port"
              /></label>
            </div>
            <label class="toggle-row">
              <input type="checkbox" class="switch" v-model="c.QUIC" />
              <span
                >启用 HTTP/3 (QUIC)
                协议（需放行同端口 UDP，关闭后仅使用 HTTP/1.1 + HTTP/2）</span
              >
            </label>
            <p class="hint">
              保留原站可选 8443 和 DNS 验证。接管 443
              前，请先把原站迁至内部端口，再配置网站反向代理。
            </p>
          </section>

          <section>
            <div class="card-head">
              <h3><Users aria-hidden="true" />代理账号</h3>
              <button type="button" @click="add">
                <Plus aria-hidden="true" />添加账号
              </button>
            </div>
            <p class="hint">
              未设置有效账号时仅提供网站。到期或停用后拒绝新连接，已有连接自然结束（如需立即断开所有连接，可在核心管理重启核心）。时间使用本地时区。
            </p>
            <div v-if="!c.Accounts?.length" class="empty-state">
              暂无代理账号，点击右上角「添加账号」创建第一个账号。
            </div>
            <div
              v-for="(a, i) in c.Accounts as User[]"
              :key="rowKey(a)"
              class="user"
            >
              <div class="pair">
                <label>用户名<input v-model.trim="a.Name" /></label>
                <label
                  >备注（可选）<input
                    v-model.trim="a.Remark"
                    placeholder="如：手机 / 家用"
                /></label>
                <label
                  >密码 · 至少 12 位
                  <div class="row input-group">
                    <input
                      :type="shown[rowKey(a)] ? 'text' : 'password'"
                      v-model="a.Password"
                      autocomplete="new-password"
                      placeholder="留空保留原密码"
                    />
                    <button
                      type="button"
                      class="icon-btn"
                      :title="shown[rowKey(a)] ? '隐藏密码' : '显示密码'"
                      @click="shown[rowKey(a)] = !shown[rowKey(a)]"
                    >
                      <EyeOff v-if="shown[rowKey(a)]" /><Eye v-else />
                    </button>
                    <button
                      type="button"
                      class="icon-btn"
                      title="复制密码"
                      :disabled="!a.Password"
                      @click="copyText(a.Password, '已复制账号密码')"
                    >
                      <Copy />
                    </button>
                    <button
                      type="button"
                      class="icon-btn"
                      title="随机密码"
                      @click="
                        a.Password = random();
                        shown[rowKey(a)] = true;
                      "
                    >
                      <Shuffle />
                    </button>
                  </div>
                </label>
                <label
                  >到期时间<input
                    type="datetime-local"
                    :value="local(a.Expires)"
                    @change="a.Expires = time($event)"
                /></label>
              </div>
              <div class="user-foot">
                <label class="toggle-row compact">
                  <input type="checkbox" class="switch" v-model="a.Enabled" />
                  <span
                    class="badge-sm"
                    :class="
                      active(a) ? 'ok' : a.Enabled ? 'warn' : 'muted'
                    "
                    >{{
                      active(a) ? "有效" : a.Enabled ? "已到期" : "禁用"
                    }}</span
                  >
                </label>
                <div class="row">
                  <button
                    type="button"
                    :disabled="dirty || !a.ID || !active(a)"
                    @click="manageSubscription(a)"
                    :title="a.ID ? '复制此账号的订阅地址' : '请先保存账号'"
                  ><Copy aria-hidden="true" />复制 Clash 订阅</button>
                  <button type="button" :disabled="dirty || !active(a)"
                    @click="openExport(a, 'https')"
                  >
                    <QrCode aria-hidden="true" />分享 / 导出
                  </button>
                  <button
                    type="button"
                    class="icon-btn danger-btn"
                    title="删除"
                    @click="c.Accounts.splice(i, 1)"
                  >
                    <Trash2 />
                  </button>
                </div>
              </div>
              <button v-if="!active(a) && a.ID && !dirty" type="button" @click="manageSubscription(a, true)">重置此账号订阅链接</button>
              <section v-if="subscription && subscription.id === a.ID && !dirty" class="subscription-panel">
                <label>此账号的 Clash 订阅地址
                  <input readonly :value="subscription.url" @focus="($event.target as HTMLInputElement).select()" />
                </label>
                <small>在 Clash Verge Rev 的「订阅」中导入此地址。需要 Mihomo 1.19.36 或更新版本。</small>
                <div class="row">
                  <button type="button" @click="copyText(subscription.url, '已复制订阅链接')">复制地址</button>
                  <button type="button" @click="manageSubscription(a, true)">重置链接</button>
                  <button type="button" @click="subscription = null">收起</button>
                </div>
              </section>
              <div
                v-if="exportBox && exportBox.accountName === a.Name"
                class="share-box"
              >
                <div class="line">
                  <div class="seg-tabs">
                    <button
                      type="button"
                      :class="{ primary: exportBox.proto === 'https' }"
                      @click="openExport(a, 'https')"
                    >
                      HTTPS (H2)
                    </button>
                    <button
                      type="button"
                      :class="{ primary: exportBox.proto === 'quic' }"
                      :disabled="!state.config.QUIC"
                      @click="openExport(a, 'quic')"
                    >
                      QUIC (H3)
                    </button>
                  </div>
                  <button
                    type="button"
                    class="icon-btn"
                    title="关闭"
                    @click="exportBox = null"
                  >
                    <X />
                  </button>
                </div>
                <div class="share-body">
                  <svg
                    v-if="exportBox.qr && exportBox.qr.length"
                    class="qr"
                    :viewBox="`0 0 ${exportBox.qr.length + 8} ${exportBox.qr.length + 8}`"
                    shape-rendering="crispEdges"
                    aria-label="分享二维码"
                  >
                    <rect
                      x="0"
                      y="0"
                      :width="exportBox.qr.length + 8"
                      :height="exportBox.qr.length + 8"
                      fill="#ffffff"
                    />
                    <rect
                      v-for="(pt, idx) in qrRects(exportBox.qr)"
                      :key="idx"
                      :x="pt.x"
                      :y="pt.y"
                      width="1"
                      height="1"
                      fill="#1f2328"
                    />
                  </svg>
                  <div v-else class="qr-fallback">
                    {{ exportBox.qrError || "内容过长，未生成二维码" }}
                  </div>
                  <div class="share-info">
                    <label
                      >客户端分享链接（{{ exportBox.proto.toUpperCase() }}）
                      <input type="text" :value="exportBox.uri" readonly
                    /></label>
                    <div class="row">
                      <button
                        type="button"
                        class="primary"
                        @click="copyText(exportBox.uri, '已复制分享链接')"
                      >
                        <Copy aria-hidden="true" />复制链接
                      </button>
                      <button type="button" @click="downloadExportJSON">
                        <Download aria-hidden="true" />下载 JSON
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </section>
        </template>

        <template v-if="page === 2">
          <section>
            <div class="card-head">
              <h3><Globe2 aria-hidden="true" />发布方式</h3>
              <div class="seg-tabs">
                <button
                  v-for="(v, k) in {
                    template: '内置模板',
                    zip: '静态网站',
                    reverse: '反向代理',
                  }"
                  :key="k"
                  type="button"
                  :class="{ primary: c.Mode === k }"
                  @click="c.Mode = k"
                >
                  {{ v }}
                </button>
              </div>
            </div>

            <template v-if="c.Mode === 'template'">
              <div class="pair">
                <label
                  >模板<select v-model="c.Site">
                    <option value="studio">林间 · 工作室</option>
                    <option value="journal">夜读 · 日志</option>
                  </select></label
                >
                <label>网站标题<input v-model="c.Title" /></label>
              </div>
              <label>正文<textarea v-model="c.Description" rows="4" /></label>
              <div class="preview" :class="c.Site">
                <small>{{
                  c.Site === "studio" ? "FIELD STUDIO" : "DAILY JOURNAL"
                }}</small>
                <h2>{{ c.Title }}</h2>
                {{ c.Description }}
              </div>
            </template>

            <template v-if="c.Mode === 'zip'">
              <label
                >上传单个 HTML 文件（.html / .htm）或根目录含 index.html 的 ZIP
                压缩包<input
                  type="file"
                  accept=".html,.htm,.zip,text/html,application/zip"
                  @change="zip"
                />
                <span v-if="c.Bundle" class="badge-sm ok" style="margin-top: 6px"
                  >已选择 {{ c.Bundle.slice(0, 8) }}</span
                >
              </label>
              <p class="hint">
                直接上传 HTML 文件将自动保存为首页 index.html（单文件上限 16
                MiB）；多文件站点请打包为 ZIP 且根目录包含 index.html。
              </p>
            </template>

            <template v-if="c.Mode === 'reverse'">
              <label
                >已有网站或伪装目标地址<input
                  v-model.trim="c.Upstream"
                  placeholder="http://127.0.0.1:8080 或 https://example.org"
              /></label>
              <p class="hint">
                支持反代本机服务（如 http://127.0.0.1:8080）或外部 HTTPS
                网站作为伪装站（如 https://example.org，将自动改写上游 Host
                头）。
              </p>
            </template>
          </section>
        </template>

        <template v-if="page === 3">
          <section>
            <div class="card-head">
              <h3>
                <ShieldCheck aria-hidden="true" />证书来源 ·
                {{ c.Domain || "请先配置域名" }}
              </h3>
              <span class="badge-sm" :class="certBadgeClass">
                {{ state.expiry || "未知到期日" }}
              </span>
            </div>
            <p class="hint" :class="{ bad: !Number.isNaN(days) && days <= 30 }">
              当前证书到期日期 {{ state.expiry || "未知" }}
              {{ !Number.isNaN(days) && days <= 30 ? "· 请及时续期" : "" }}
            </p>
            <label
              >托管方式<select v-model="c.Cert">
                <option value="auto">Let’s Encrypt 自动管理（443）</option>
                <option value="file">本地路径 / 上传 / DNS 签发</option>
              </select></label
            >
            <template v-if="c.Cert === 'file'">
              <div class="pair">
                <label
                  >完整证书链路径<input
                    v-model.trim="c.Chain"
                    placeholder="/etc/navie/certs/fullchain.pem"
                /></label>
                <label
                  >私钥路径<input
                    v-model.trim="c.Key"
                    placeholder="/etc/navie/certs/key.pem"
                /></label>
              </div>
              <div class="pair">
                <label
                  >证书 PEM / CRT<input
                    ref="certInput"
                    type="file"
                    @change="cert = file($event)"
                /></label>
                <label
                  >私钥 PEM / KEY<input
                    ref="keyInput"
                    type="file"
                    @change="key = file($event)"
                /></label>
              </div>
              <button
                type="button"
                class="primary"
                :disabled="!key || !cert"
                @click="requestCert(false)"
              >
                <Upload aria-hidden="true" />上传并验证
              </button>
            </template>
          </section>

          <section>
            <div class="card-head">
              <h3><KeyRound aria-hidden="true" />DNS 自动签发与续期</h3>
            </div>
            <p class="hint">
              使用前请先在服务器执行 <code>sudo navie tools</code> 安装
              acme.sh。签发将在后台执行，完成后请点击「保存并应用」。
            </p>
            <div class="pair">
              <label
                >服务商<select v-model="provider" @change="keys = {}">
                  <option v-for="(v, k) in providers" :key="k" :value="k">
                    {{ v[0] }}
                  </option>
                </select></label
              >
              <label>联系邮箱<input type="email" v-model.trim="mail" /></label>
              <label v-for="k in providers[provider].slice(1)" :key="k"
                >{{ k
                }}<input type="password" autocomplete="off" v-model="keys[k]"
              /></label>
            </div>
            <template v-if="provider === 'other'">
              <label
                >acme.sh 插件名（省略 dns_）<input v-model.trim="extra"
              /></label>
              <label
                >凭据 JSON<textarea
                  v-model="keys.JSON"
                  placeholder='{"CF_Token":"..."}'
              /></label>
            </template>
            <label class="toggle-row">
              <input type="checkbox" class="switch" v-model="wild" />
              <span>同时签发 *.{{ c.Domain }}</span>
            </label>
            <button
              type="button"
              class="primary"
              :disabled="!c.Domain || !!task?.running"
              @click="requestCert(true)"
            >
              <KeyRound aria-hidden="true" />申请证书
            </button>
          </section>

          <section>
            <div class="card-head">
              <h3><History aria-hidden="true" />DNS 续期日志</h3>
            </div>
            <pre class="log-box">{{
              state.renewal || "暂无定时检查记录"
            }}</pre>
          </section>
        </template>

        <template v-if="page === 4">
          <section>
            <div class="card-head">
              <h3>
                <Cpu aria-hidden="true" />当前核心 ·
                {{ state.version || "未安装" }}
              </h3>
              <span class="badge-sm" :class="coreStatusClass">{{
                coreStatusText
              }}</span>
            </div>
            <p class="hint">
              {{ state.platform }} ·
              优先使用官方核心，缺少匹配版本时本机编译（需已执行
              <code>sudo navie tools</code>）。安装将在后台执行。
            </p>
            <div class="row" style="margin-bottom: 12px">
              <button type="button" @click="fetchReleases">
                <RefreshCw aria-hidden="true" />获取上游版本
              </button>
            </div>
            <label
              >目标版本<input
                list="tags"
                placeholder="v2.11.7-naive2"
                v-model.trim="tag"
              /><datalist id="tags">
                <option v-for="v in versions" :key="v">{{ v }}</option>
              </datalist></label
            >
            <div class="row">
              <button
                type="button"
                class="primary"
                :disabled="!tag || !!task?.running"
                @click="install(false)"
              >
                安装指定版本<ChevronRight aria-hidden="true" />
              </button>
              <button
                v-if="!state.running"
                type="button"
                :disabled="!state.version || !!task?.running"
                @click="coreAction('start', '启动')"
              >
                <Play aria-hidden="true" />启动核心
              </button>
              <button
                v-else
                type="button"
                class="danger-btn"
                :disabled="!state.version || !!task?.running"
                @click="coreAction('stop', '停止')"
              >
                <Square aria-hidden="true" />停止核心
              </button>
              <button
                type="button"
                :disabled="!state.version || !!task?.running"
                @click="coreAction('restart', '重启')"
              >
                <RotateCcw aria-hidden="true" />重启核心
              </button>
            </div>
          </section>

          <section>
            <div class="card-head">
              <h3><Upload aria-hidden="true" />自定义核心</h3>
            </div>
            <p class="hint">
              仅上传可信的 Linux 可执行文件。校验值应来自独立的可信来源。
            </p>
            <div class="pair">
              <label
                >核心文件<input type="file" @change="bin = file($event)"
              /></label>
              <label>SHA-256<input v-model.trim="sha" /></label>
            </div>
            <button
              type="button"
              class="primary"
              :disabled="!bin || sha.length !== 64 || !!task?.running"
              @click="install(true)"
            >
              上传并安装
            </button>
          </section>
        </template>

        <template v-if="page === 5">
          <section>
            <div class="card-head">
              <h3><Settings aria-hidden="true" />自定义面板访问路径</h3>
              <code>{{ state.panelPath || "/" }}</code>
            </div>
            <p class="hint">
              设置后访问非该前缀路径将返回 404，可防止路径扫描。若遗忘路径，可在终端运行
              <code>sudo n-ui</code> 选 7 重置为 <code>/</code>。
            </p>
            <div class="pair align-end">
              <label
                >路径前缀（如 /panel-abc/，留空或 / 恢复根路径）<input
                  v-model.trim="panelPathInput"
                  placeholder="/panel-abc/"
              /></label>
              <div class="field-action">
                <button type="button" class="primary" @click="savePanelPath">
                  保存面板路径
                </button>
              </div>
            </div>
          </section>

          <section>
            <div class="card-head">
              <h3><Lock aria-hidden="true" />修改管理员口令</h3>
            </div>
            <form @submit.prevent="updatePassword">
              <div class="pair align-end">
                <label
                  >当前口令<input
                    type="password"
                    autocomplete="current-password"
                    v-model="currentPwd"
                    required
                /></label>
                <label
                  >新口令 · 12–72 位<input
                    type="password"
                    autocomplete="new-password"
                    v-model="nextPwd"
                    required
                /></label>
                <label
                  >确认新口令<input
                    type="password"
                    autocomplete="new-password"
                    v-model="confirmPwd"
                    required
                /></label>
                <div class="field-action">
                  <button
                    type="submit"
                    class="primary"
                    :disabled="!currentPwd || !nextPwd || !confirmPwd"
                  >
                    更新口令
                  </button>
                </div>
              </div>
            </form>
          </section>

          <section>
            <div class="card-head">
              <h3><ShieldAlert aria-hidden="true" />两步验证（2FA / TOTP）</h3>
              <span
                class="badge-sm"
                :class="state.totpEnabled ? 'ok' : 'muted'"
              >
                {{ state.totpEnabled ? "已开启" : "未开启" }}
              </span>
            </div>
            <p class="hint">
              支持 Google Authenticator / 2FAS / 1Password
              等标准验证器。如丢失设备可在终端运行
              <code>sudo n-ui</code> 选 6 紧急关闭。
            </p>
            <template v-if="!state.totpEnabled">
              <button v-if="!totpSetup" type="button" @click="startTOTPSetup">
                <QrCode aria-hidden="true" />生成绑定二维码
              </button>
              <div v-else class="share-box">
                <div class="share-body">
                  <svg
                    class="qr"
                    :viewBox="`0 0 ${totpSetup.qr.length + 8} ${totpSetup.qr.length + 8}`"
                    shape-rendering="crispEdges"
                    aria-label="2FA 二维码"
                  >
                    <rect
                      x="0"
                      y="0"
                      :width="totpSetup.qr.length + 8"
                      :height="totpSetup.qr.length + 8"
                      fill="#ffffff"
                    />
                    <rect
                      v-for="(pt, idx) in qrRects(totpSetup.qr)"
                      :key="idx"
                      :x="pt.x"
                      :y="pt.y"
                      width="1"
                      height="1"
                      fill="#1f2328"
                    />
                  </svg>
                  <div class="share-info">
                    <label
                      >手动输入密钥（Base32）
                      <div class="row input-group">
                        <input type="text" :value="totpSetup.secret" readonly />
                        <button
                          type="button"
                          @click="copyText(totpSetup!.secret, '已复制 2FA 密钥')"
                        >
                          <Copy aria-hidden="true" />复制
                        </button>
                      </div>
                    </label>
                    <label
                      >输入验证器显示的 6 位验证码<input
                        type="text"
                        inputmode="numeric"
                        maxlength="6"
                        v-model="totpEnableCode"
                        placeholder="000000"
                    /></label>
                    <div class="row">
                      <button
                        type="button"
                        class="primary"
                        :disabled="totpEnableCode.trim().length !== 6"
                        @click="confirmEnableTOTP"
                      >
                        确认启用 2FA
                      </button>
                      <button type="button" @click="totpSetup = null">
                        取消
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </template>
            <template v-else>
              <div class="pair">
                <label
                  >当前管理员口令<input
                    type="password"
                    v-model="totpDisablePwd"
                /></label>
                <label
                  >当前 6 位动态验证码<input
                    type="text"
                    inputmode="numeric"
                    maxlength="6"
                    v-model="totpDisableCode"
                    placeholder="000000"
                /></label>
              </div>
              <button
                type="button"
                class="danger-btn"
                :disabled="
                  !totpDisablePwd || totpDisableCode.trim().length !== 6
                "
                @click="disableTOTP"
              >
                关闭两步验证
              </button>
            </template>
          </section>

          <section>
            <div class="card-head">
              <h3><Download aria-hidden="true" />配置备份与恢复</h3>
            </div>
            <p class="hint">
              备份包含代理入口、全部账号及密码、网站设置和面板路径，并附带
              SHA-256 校验；不包含管理员口令哈希与 2FA 密钥，恢复不会锁死登录。
            </p>
            <div class="row" style="margin-bottom: 14px">
              <button type="button" class="primary" @click="downloadBackup">
                <Download aria-hidden="true" />下载配置备份
              </button>
            </div>
            <label
              >选择备份 JSON 文件<input
                ref="backupInput"
                type="file"
                accept=".json"
                @change="backupFile = file($event)"
            /></label>
            <button
              type="button"
              :disabled="!backupFile"
              @click="restoreFromBackup"
            >
              <Upload aria-hidden="true" />恢复配置
            </button>
          </section>

          <section>
            <div class="card-head">
              <h3><History aria-hidden="true" />登录与安全审计日志</h3>
              <button type="button" @click="loadAudit">
                <RefreshCw aria-hidden="true" />刷新日志
              </button>
            </div>
            <p v-if="!audits.length" class="hint">暂无审计记录。</p>
            <div
              v-for="(item, idx) in audits"
              :key="item.time + '-' + idx"
              class="line audit-row"
            >
              <div class="audit-main">
                <b :class="item.ok ? 'ok-tag' : 'bad-tag'">{{
                  item.ok ? "成功" : "失败"
                }}</b>
                <span class="audit-detail">
                  {{ item.action }} · {{ item.detail }}</span
                >
              </div>
              <small>{{ item.time }} · {{ item.ip }}</small>
            </div>
          </section>
        </template>
      </fieldset>

      <footer class="main-foot">
        <span>n-ui {{ state.panelVersion }} · {{ state.platform }}</span>
      </footer>
    </main>
  </div>
</template>
