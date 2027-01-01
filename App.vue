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
  User as UserIcon,
  CheckCircle2,
  AlertCircle,
  Link2,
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

type DomainSite = {
  Domain: string;
  Mode?: "inherit" | "template" | "zip" | "reverse";
  Upstream?: string;
  Site?: "studio" | "journal";
  Title?: string;
  Description?: string;
  Bundle?: string;
};

type ExportData = {
  accountId?: string;
  accountName: string;
  format: "generic" | "singbox";
  host?: string;
  domains?: string[];
  listen?: string;
  proxy?: string;
  uri?: string;
  remoteUrl?: string;
  qr?: string[] | null;
  qrError?: string;
  proto: "https" | "quic";
  quic: boolean;
  tun?: boolean;
  singbox?: Record<string, any>;
  needOrigin?: boolean;
  originInput?: string;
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
function checkLoopbackHostname(raw: string): boolean {
  const h = raw.trim().toLowerCase().replace(/\.$/, "");
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "[::1]" ||
    h === "::1" ||
    /^127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(
      h,
    )
  );
}

const isLoopbackHost = checkLoopbackHostname(location.hostname);
const plainRemote = location.protocol === "http:" && !isLoopbackHost;
const isSecureContextUI = location.protocol === "https:";

const page = ref(0),
  loginUsername = ref(""),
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

// Theme & collapsible rail preferences
const themeMode = ref<ThemeMode>("auto");
const isDark = ref(false);
const sidebarCollapsed = ref(false);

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

let sysDarkQuery: MediaQueryList | null = null;
const onSysThemeChange = () => {
  if (themeMode.value === "auto") applyThemeMode("auto");
};
const onVisChange = () => {
  if (!document.hidden) onSysThemeChange();
};

// Credentials & panel settings state
const adminUserInput = ref(""),
  savedAdminUser = ref(""),
  savedPanelPath = ref("/"),
  metaInitialized = ref(false),
  credForm = ref<HTMLFormElement>(),
  currentPwd = ref(""),
  nextPwd = ref(""),
  confirmPwd = ref(""),
  credPwdShown = ref(false),
  panelPathInput = ref(""),
  totpSetup = ref<{ secret: string; uri: string; qr: string[] } | null>(null),
  totpEnableCode = ref(""),
  totpDisablePwd = ref(""),
  totpDisableCode = ref(""),
  backupFile = ref<File>(),
  backupInput = ref<HTMLInputElement>(),
  audits = ref<AuditEntry[]>([]);

const editorRevision = ref("");
const editorBaseline = ref("");

// Shared external HTTPS panel origin (remembered across Clash & sing-box drawers in this session)
const externalOrigin = ref(
  location.protocol === "https:" && !isLoopbackHost ? location.origin : "",
);

// Inline Clash subscription drawer (zero native window.prompt)
const subscription = ref<{
  id: string;
  url: string;
  needOrigin?: boolean;
  originInput?: string;
  rotatePending?: boolean;
} | null>(null);
const exportBox = ref<ExportData | null>(null);

const extraDomainInput = ref("");
const siteTarget = ref("primary");

const provider = ref("cf"),
  extra = ref(""),
  mail = ref(""),
  wild = ref(false),
  keys = ref<Record<string, string>>({});

const providers: Record<string, string[]> = {
  cf: ["Cloudflare", "CF_Token"],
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

let noticeTimer: ReturnType<typeof setTimeout> | null = null;
function setFeedback(msg: string, isErr = false) {
  if (noticeTimer !== null) {
    clearTimeout(noticeTimer);
    noticeTimer = null;
  }
  notice.value = msg;
  failed.value = isErr;
  if (msg && !isErr && state.value) {
    noticeTimer = setTimeout(() => {
      if (!failed.value && notice.value === msg) notice.value = "";
      noticeTimer = null;
    }, 6000);
  }
}

const dirty = computed(
  () =>
    state.value &&
    (!!state.value.draft ||
      !!extraDomainInput.value.trim() ||
      JSON.stringify(c.value) !== editorBaseline.value ||
      c.value.Accounts?.some((a: User) => !a.ID)),
);

watch(dirty, (isDirty) => {
  if (isDirty) {
    exportBox.value = null;
    subscription.value = null;
  }
});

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
const activeRatio = computed(() =>
  totalCount.value > 0
    ? Math.round((activeCount.value / totalCount.value) * 100)
    : 0,
);

const days = computed(() => {
  if (!state.value?.expiry) return NaN;
  return Math.floor((Date.parse(state.value.expiry) - Date.now()) / 86400000);
});
const certRatio = computed(() => {
  if (Number.isNaN(days.value)) return 0;
  return Math.max(0, Math.min(100, Math.round((days.value / 90) * 100)));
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

function isCoreOwnPort(portKey: string | number, isUDP = false): boolean {
  if (!state.value?.running) return false;
  const p = Number(portKey);
  const cfgPort = Number(state.value.config?.Port);
  if (!isUDP) {
    return p === cfgPort || (p === 80 && state.value.config?.Cert === "auto");
  }
  return !!state.value.config?.QUIC && p === cfgPort;
}

const portSummary = computed(() => {
  const tcpEntries = Object.entries(state.value?.ports || {}) as [
    string,
    boolean,
  ][];
  const udpEntries = Object.entries(state.value?.udpPorts || {}) as [
    string,
    boolean,
  ][];
  const total = tcpEntries.length + udpEntries.length;
  const ready =
    tcpEntries.filter(([p, free]) => free || isCoreOwnPort(p, false)).length +
    udpEntries.filter(([p, free]) => free || isCoreOwnPort(p, true)).length;
  return { free: ready, total };
});

// Actionable security & readiness checklist for Overview right column (100% real state)
const readinessChecks = computed(() => {
  if (!state.value) return [];
  const extraCnt = Array.isArray(state.value.config?.ExtraDomains)
    ? state.value.config.ExtraDomains.length
    : 0;
  const domainLabel = state.value.config?.Domain
    ? extraCnt > 0
      ? `${state.value.config.Domain} 等 ${1 + extraCnt} 个域名`
      : state.value.config.Domain
    : "";
  return [
    {
      label: "代理核心已安装并运行",
      ok: !!state.value.running,
      hint: state.value.running
        ? state.value.version || "运行正常"
        : state.value.version
          ? "核心已安装但未启动"
          : "请先安装核心",
      action: state.value.version ? "管理核心" : "去安装",
      tab: 4,
    },
    {
      label: "代理域名与有效账号",
      ok: !!state.value.config?.Domain && activeCount.value > 0,
      hint:
        domainLabel && activeCount.value > 0
          ? `${domainLabel} · ${activeCount.value} 个有效账号`
          : "需配置域名并启用至少 1 个账号",
      action: "去配置",
      tab: 1,
    },
    {
      label: "自定义管理员用户名",
      ok: !state.value.defaultAdminUser,
      hint: state.value.defaultAdminUser
        ? "当前仍为默认用户名 admin，建议立即更改"
        : `当前账号 ${state.value.adminUser}`,
      action: "去修改",
      tab: 5,
    },
    {
      label: "两步验证（2FA / TOTP）",
      ok: !!state.value.totpEnabled,
      hint: state.value.totpEnabled
        ? "登录需验证 6 位动态码"
        : "建议开启以抵御凭据泄露",
      action: "去开启",
      tab: 5,
    },
    {
      label: "自定义面板访问路径",
      ok: !!state.value.panelPath && state.value.panelPath !== "/",
      hint:
        state.value.panelPath && state.value.panelPath !== "/"
          ? state.value.panelPath
          : "当前为根路径 /，可自定义前缀隐藏入口",
      action: "去设置",
      tab: 5,
    },
  ];
});

// Inline validation for admin credentials form
const adminUserValid = computed(() =>
  /^[a-zA-Z0-9_.-]{3,32}$/.test(adminUserInput.value.trim()),
);
const adminUserChanged = computed(
  () =>
    !!state.value &&
    adminUserInput.value.trim() !== (savedAdminUser.value || "admin"),
);
const credDirty = computed(
  () =>
    !!state.value &&
    (adminUserInput.value !== savedAdminUser.value ||
      !!currentPwd.value ||
      !!nextPwd.value ||
      !!confirmPwd.value),
);
const panelPathDirty = computed(
  () => !!state.value && panelPathInput.value.trim() !== savedPanelPath.value,
);
const nextPwdBytes = computed(() => new TextEncoder().encode(nextPwd.value).length);
const nextPwdValid = computed(
  () =>
    !nextPwd.value ||
    (!/[\r\n\0]/.test(nextPwd.value) &&
      nextPwdBytes.value >= 12 &&
      nextPwdBytes.value <= 72),
);
const confirmPwdMatch = computed(
  () => !nextPwd.value || nextPwd.value === confirmPwd.value,
);
const canSubmitCredentials = computed(() => {
  if (!currentPwd.value) return false;
  if (!adminUserChanged.value && !nextPwd.value) return false;
  if (adminUserChanged.value && !adminUserValid.value) return false;
  if (nextPwd.value && (!nextPwdValid.value || !confirmPwdMatch.value))
    return false;
  return true;
});

const savedAccountIds = computed<Set<string>>(() => {
  const src = state.value?.draft || state.value?.config;
  const list: User[] = Array.isArray(src?.Accounts) ? src.Accounts : [];
  return new Set(list.map((x) => x.ID || "").filter(Boolean));
});

function accountNameIssue(a: User, idx: number): string {
  const name = (a.Name || "").trim();
  if (!name) return "";
  if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(name)) {
    return "用户名须为 1–64 位字母、数字、. _ -";
  }
  const list: User[] = Array.isArray(c.value?.Accounts) ? c.value.Accounts : [];
  for (let j = 0; j < list.length; j++) {
    if (j !== idx && (list[j]?.Name || "").trim() === name) {
      return "该用户名与其他账号重复";
    }
  }
  return "";
}

const duplicateExtraDomain = computed<string>(() => {
  const primary = (c.value?.Domain || "").trim().toLowerCase();
  if (!primary) return "";
  const extras: DomainSite[] = Array.isArray(c.value?.ExtraDomains)
    ? c.value.ExtraDomains
    : [];
  const hit = extras.find(
    (ed) => (ed?.Domain || "").trim().toLowerCase() === primary,
  );
  return hit ? primary : "";
});

const allDomains = computed<string[]>(() => {
  const out: string[] = [];
  const seen = new Set<string>();
  const primary = (c.value?.Domain || "").trim().toLowerCase();
  if (primary) {
    seen.add(primary);
    out.push(primary);
  }
  const extras: DomainSite[] = Array.isArray(c.value?.ExtraDomains)
    ? c.value.ExtraDomains
    : [];
  for (const ed of extras) {
    const d = (ed?.Domain || "").trim().toLowerCase();
    if (d && !seen.has(d)) {
      seen.add(d);
      out.push(d);
    }
  }
  return out;
});

const activeExtraSite = computed<DomainSite | null>(() => {
  if (siteTarget.value === "primary") return null;
  const extras: DomainSite[] = Array.isArray(c.value?.ExtraDomains)
    ? c.value.ExtraDomains
    : [];
  return extras.find((x) => x.Domain === siteTarget.value) || null;
});

function extraSiteModeLabel(mode?: string) {
  switch (mode) {
    case "template":
      return "独立模板";
    case "zip":
      return "独立静态";
    case "reverse":
      return "独立反代";
    default:
      return "复用主站";
  }
}

function addExtraDomain() {
  const d = extraDomainInput.value.trim().toLowerCase();
  if (!d) return;
  if (!Array.isArray(c.value.ExtraDomains)) c.value.ExtraDomains = [];
  if (allDomains.value.includes(d)) {
    setFeedback(`域名 ${d} 已存在`, true);
    return;
  }
  if (1 + c.value.ExtraDomains.length >= 10) {
    setFeedback("最多支持配置 10 个域名（1 个主域名 + 9 个附加域名）", true);
    return;
  }
  if (
    d.length > 253 ||
    !/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(
      d,
    )
  ) {
    setFeedback("请输入有效域名，例如 node2.example.com", true);
    return;
  }
  c.value.ExtraDomains.push({
    Domain: d,
    Mode: "inherit",
    Site: "studio",
    Title: "林间工作室",
    Description: "记录城市、自然与日常生活。",
    Upstream: "",
    Bundle: "",
  });
  extraDomainInput.value = "";
}

function flushPendingExtraDomain(): boolean {
  if (!extraDomainInput.value.trim()) return true;
  addExtraDomain();
  return !extraDomainInput.value.trim();
}

function removeExtraDomain(idx: number) {
  if (!Array.isArray(c.value.ExtraDomains)) return;
  const removed = c.value.ExtraDomains[idx];
  c.value.ExtraDomains.splice(idx, 1);
  if (removed && siteTarget.value === removed.Domain) {
    siteTarget.value = "primary";
  }
}

function openExtraSiteConfig(dom: string) {
  siteTarget.value = dom;
  page.value = 2;
}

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
    metaInitialized.value = false;
    currentPwd.value = "";
    nextPwd.value = "";
    confirmPwd.value = "";
  }
  if (!r.ok) throw Error(await r.text());
  return r.json();
}

async function job(label: string, fn: () => Promise<any>, msg = "") {
  if (busy.value) return;
  busy.value = label;
  setFeedback("", false);
  try {
    const out = await fn();
    if (typeof out === "string" && out) {
      setFeedback(out, false);
    } else if (msg) {
      setFeedback(msg, false);
    }
  } catch (e: any) {
    setFeedback(e.message, true);
  } finally {
    busy.value = "";
  }
}

const consumedDnsTasks = new Set<string>();
const DNS_TASK_STORAGE_KEY = "nui-consumed-dns-task";

function isDnsTaskConsumed(id: string): boolean {
  if (!id) return true;
  if (consumedDnsTasks.has(id)) return true;
  try {
    return sessionStorage.getItem(DNS_TASK_STORAGE_KEY) === id;
  } catch {
    return false;
  }
}

function markDnsTaskConsumed(id: string) {
  if (!id) return;
  consumedDnsTasks.add(id);
  try {
    sessionStorage.setItem(DNS_TASK_STORAGE_KEY, id);
  } catch {}
}

function applyCompletedDnsTask(
  t: TaskStatus | null,
  fromPoll = false,
): boolean {
  if (
    !t ||
    t.op !== "dns" ||
    t.running ||
    !t.done ||
    t.error ||
    !t.result?.Chain ||
    !t.result?.Key
  ) {
    return false;
  }
  if (
    c.value?.Cert === "file" &&
    c.value?.Chain === t.result.Chain &&
    c.value?.Key === t.result.Key
  ) {
    markDnsTaskConsumed(t.id);
    return false;
  }
  if (!fromPoll && isDnsTaskConsumed(t.id)) {
    return false;
  }
  const resDom = String(t.result.Domain || "")
    .trim()
    .toLowerCase();
  const curDom = String(c.value?.Domain || "")
    .trim()
    .toLowerCase();
  if (resDom && curDom && curDom !== resDom) {
    return false;
  }
  if (resDom && !curDom) {
    c.value.Domain = resDom;
  }
  if (Array.isArray(t.result.Domains) && t.result.Domains.length > 1) {
    if (!Array.isArray(c.value.ExtraDomains)) c.value.ExtraDomains = [];
    for (const rawD of t.result.Domains.slice(1)) {
      const d = String(rawD || "")
        .trim()
        .toLowerCase();
      if (
        d &&
        d !== String(c.value.Domain || "").trim().toLowerCase() &&
        !c.value.ExtraDomains.some(
          (x: DomainSite) =>
            String(x.Domain || "")
              .trim()
              .toLowerCase() === d,
        )
      ) {
        c.value.ExtraDomains.push({
          Domain: d,
          Mode: "inherit",
          Site: "studio",
          Title: "林间工作室",
          Description: "记录城市、自然与日常生活。",
          Upstream: "",
          Bundle: "",
        });
      }
    }
  }
  c.value.Chain = t.result.Chain;
  c.value.Key = t.result.Key;
  c.value.Cert = "file";
  markDnsTaskConsumed(t.id);
  if (fromPoll) {
    keys.value = {};
  }
  setFeedback("证书已签发就绪，请点击「保存并应用」", false);
  return true;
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
        setFeedback(t.error, true);
        return;
      }
      if (t.op === "dns" && t.result) {
        applyCompletedDnsTask(t, true);
      } else if (t.op === "install") {
        await syncMeta();
        setFeedback("核心已安装", false);
      } else {
        setFeedback("后台任务已完成", false);
      }
    } catch (e: any) {
      setFeedback(e.message, true);
    }
  }, 1500);
}

async function loadAudit() {
  try {
    audits.value = (await api("audit")) || [];
  } catch {}
}

async function syncMeta(opts?: {
  resetCredentials?: boolean;
  resetPanelPath?: boolean;
}) {
  state.value = await api("state");
  const nextPath = state.value.panelPath || "/";
  const nextUser = state.value.adminUser || "admin";
  if (
    !metaInitialized.value ||
    opts?.resetPanelPath ||
    panelPathInput.value === savedPanelPath.value
  ) {
    panelPathInput.value = nextPath;
  }
  if (
    !metaInitialized.value ||
    opts?.resetCredentials ||
    adminUserInput.value === savedAdminUser.value
  ) {
    adminUserInput.value = nextUser;
  }
  savedPanelPath.value = nextPath;
  savedAdminUser.value = nextUser;
  metaInitialized.value = true;
  task.value = state.value.task || null;
  if (task.value?.running) {
    schedulePoll(task.value.id);
  }
}

function resetCredentialsDraft() {
  adminUserInput.value =
    savedAdminUser.value || state.value?.adminUser || "admin";
  currentPwd.value = "";
  nextPwd.value = "";
  confirmPwd.value = "";
  credPwdShown.value = false;
}

async function load(resetAll = false) {
  await syncMeta({ resetCredentials: resetAll, resetPanelPath: resetAll });
  if (resetAll) {
    currentPwd.value = "";
    nextPwd.value = "";
    confirmPwd.value = "";
    credPwdShown.value = false;
    extraDomainInput.value = "";
    exportBox.value = null;
    if (task.value?.op === "dns" && task.value.done) {
      markDnsTaskConsumed(task.value.id);
    }
  }
  const src = state.value.draft || state.value.config;
  editorRevision.value = state.value.revision;
  subscription.value = null;
  c.value = structuredClone(JSON.parse(JSON.stringify(src)));
  c.value.TLSMin = c.value.TLSMin === "tls1.3" ? "tls1.3" : "tls1.2";
  if (!Array.isArray(c.value.Accounts)) c.value.Accounts = [];
  if (!Array.isArray(c.value.ExtraDomains)) c.value.ExtraDomains = [];
  for (const ed of c.value.ExtraDomains) {
    if (!ed.Mode) ed.Mode = "inherit";
    if (!ed.Site) ed.Site = "studio";
  }
  if (
    siteTarget.value !== "primary" &&
    !c.value.ExtraDomains.some((x: DomainSite) => x.Domain === siteTarget.value)
  ) {
    siteTarget.value = "primary";
  }
  editorBaseline.value = JSON.stringify(c.value);
  if (!resetAll) {
    applyCompletedDnsTask(task.value, false);
  }
  if (page.value === 5) {
    await loadAudit();
  }
}

function discardDraft() {
  if (!confirm("确认放弃待应用草稿并恢复显示当前线上配置？")) return;
  job(
    "放弃草稿",
    async () => {
      await api("draft/discard", { Revision: editorRevision.value });
      await load();
    },
    "已放弃草稿，当前线上配置未受影响",
  );
}

watch(page, (p) => {
  if (p === 5 && state.value) loadAudit();
});

function refresh() {
  if (
    !(dirty.value || credDirty.value || panelPathDirty.value) ||
    confirm("放弃未应用的更改？")
  ) {
    job("刷新", () => load(true));
  }
}

function onKeydown(e: KeyboardEvent) {
  if (
    !(e.ctrlKey || e.metaKey) ||
    e.altKey ||
    e.key.toLowerCase() !== "s"
  ) {
    return;
  }
  if (!state.value) return;
  e.preventDefault();
  if (busy.value) return;

  const activeEl = document.activeElement as HTMLElement | null;
  if (activeEl?.closest('[data-save-scope="credentials"]')) {
    if (canSubmitCredentials.value) {
      saveCredentials();
    } else {
      credForm.value?.reportValidity();
    }
    return;
  }
  if (activeEl?.closest('[data-save-scope="panel-path"]')) {
    if (panelPathDirty.value) {
      savePanelPath();
    }
    return;
  }
  // Only dispatch proxy apply() on configuration pages, never from Panel Settings or Core.
  if (page.value <= 3 && dirty.value) {
    apply();
  }
}

onMounted(async () => {
  try {
    const savedMode = localStorage.getItem("nui-theme-mode") as ThemeMode | null;
    applyThemeMode(savedMode || "auto");
    sidebarCollapsed.value = localStorage.getItem("nui-sidebar") === "collapsed";
    if (sidebarCollapsed.value) {
      document.documentElement.setAttribute("data-sidebar", "collapsed");
    }
  } catch {
    applyThemeMode("auto");
  }
  sysDarkQuery = window.matchMedia?.("(prefers-color-scheme: dark)") || null;
  sysDarkQuery?.addEventListener?.("change", onSysThemeChange);
  document.addEventListener("visibilitychange", onVisChange);
  window.addEventListener("focus", onSysThemeChange);
  window.addEventListener("keydown", onKeydown);
  try {
    await load();
  } catch {}
});

onUnmounted(() => {
  stopPoll();
  if (noticeTimer !== null) clearTimeout(noticeTimer);
  sysDarkQuery?.removeEventListener?.("change", onSysThemeChange);
  document.removeEventListener("visibilitychange", onVisChange);
  window.removeEventListener("focus", onSysThemeChange);
  window.removeEventListener("keydown", onKeydown);
});

function login() {
  job("登录", async () => {
    const res = await api("login", {
      Username: loginUsername.value.trim(),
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
    await load(true);
  });
}

function logout() {
  job("退出", async () => {
    stopPoll();
    await api("logout");
    location.reload();
  });
}

function saveCredentials() {
  job("更新登录凭据", async () => {
    if (!currentPwd.value) throw Error("请输入当前登录密码");
    const nextUser = adminUserInput.value.trim();
    const uChanged = nextUser !== (state.value?.adminUser || "admin");
    if (uChanged && !adminUserValid.value) {
      throw Error("管理员用户名须为 3–32 位字母、数字、. _ -");
    }
    if (nextPwd.value) {
      if (!nextPwdValid.value) throw Error("新登录密码须为 12–72 字节");
      if (!confirmPwdMatch.value) throw Error("两次输入的新密码不一致");
    }
    if (!uChanged && !nextPwd.value) {
      throw Error("请修改用户名或填写新密码后再保存");
    }
    const res = await api("credentials", {
      Current: currentPwd.value,
      Username: nextUser,
      Next: nextPwd.value,
    });
    currentPwd.value = "";
    nextPwd.value = "";
    confirmPwd.value = "";
    credPwdShown.value = false;
    await syncMeta({ resetCredentials: true });
    await loadAudit();
    if (res?.userChanged && res?.passwordChanged) {
      return `已更新管理员用户名（${res.adminUser}）与登录密码，其他登录会话已注销`;
    }
    if (res?.userChanged) {
      return `已更新管理员用户名为 ${res.adminUser}，其他登录会话已注销`;
    }
    return "管理员登录密码已更新，其他登录会话已注销";
  });
}

function savePanelPath() {
  let target = panelPathInput.value.trim();
  if (!target || target === "/") {
    target = "/";
  } else {
    if (!target.startsWith("/")) target = "/" + target;
    if (!target.endsWith("/")) target += "/";
  }
  const hasProxyEdits = JSON.stringify(c.value) !== editorBaseline.value;
  if (
    target !== location.pathname &&
    (hasProxyEdits || credDirty.value) &&
    !confirm(
      "切换面板路径将刷新页面，未保存的配置或登录凭据编辑将会丢失，是否继续？",
    )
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
    await syncMeta({ resetPanelPath: true });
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
    "两步验证已开启，其他旧会话已注销，下次登录需输入 6 位动态码",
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
    "配置备份已下载（包含代理账号口令，不含面板管理员凭据）",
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
  if (!flushPendingExtraDomain()) return;
  const port = Number(c.value.Port);
  if (!Number.isInteger(port) || port < 1 || port > 65535 || port === 80) {
    setFeedback("请输入 1–65535 之间且不为 80 的有效 HTTPS 端口", true);
    return;
  }
  c.value.Port = port;
  c.value.Domain = (c.value.Domain || "").trim().toLowerCase();
  c.value.TLSMin = c.value.TLSMin === "tls1.3" ? "tls1.3" : "tls1.2";
  if (duplicateExtraDomain.value) {
    setFeedback(
      `主服务域名与附加域名 ${duplicateExtraDomain.value} 重复，请修改或移除重复项`,
      true,
    );
    return;
  }
  const accounts: User[] = Array.isArray(c.value.Accounts)
    ? c.value.Accounts
    : [];
  for (let i = 0; i < accounts.length; i++) {
    const a = accounts[i];
    const name = (a.Name || "").trim();
    if (!name) {
      setFeedback(`请填写第 ${i + 1} 个代理账号的用户名（或点随机账号名生成）`, true);
      return;
    }
    const issue = accountNameIssue(a, i);
    if (issue) {
      setFeedback(`账号 ${name}：${issue}`, true);
      return;
    }
    if (!a.Password && !savedAccountIds.value.has(a.ID || "")) {
      setFeedback(`新添加的账号 ${name} 请填写至少 12 位密码或点随机密码生成`, true);
      return;
    }
  }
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
      if (
        res &&
        typeof res === "object" &&
        "panelPath" in res &&
        (res.panelPath || "/") !== location.pathname
      ) {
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

const USERNAME_CHARS = "abcdefghjkmnpqrstuvwxyz23456789";

function random() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
}

function randomUsername(exclude?: User): string {
  const taken = new Set(
    (c.value.Accounts || [])
      .filter((x: User) => x !== exclude && x.Name)
      .map((x: User) => x.Name.trim()),
  );
  const limit = Math.floor(256 / USERNAME_CHARS.length) * USERNAME_CHARS.length;
  for (let tries = 0; tries < 32; tries++) {
    let suffix = "";
    while (suffix.length < 8) {
      const buf = crypto.getRandomValues(new Uint8Array(16));
      for (const byte of buf) {
        if (byte < limit) {
          suffix += USERNAME_CHARS[byte % USERNAME_CHARS.length];
          if (suffix.length === 8) break;
        }
      }
    }
    const cand = "u_" + suffix;
    if (!taken.has(cand)) return cand;
  }
  return "u_" + random().slice(0, 10);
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

function addRandom() {
  const u: User = {
    ID: random().slice(0, 16),
    Name: randomUsername(),
    Password: random(),
    Remark: "",
    Enabled: true,
    Expires: "",
  };
  c.value.Accounts.push(u);
  shown.value[rowKey(u)] = true;
  setFeedback(`已生成随机账号 ${u.Name} 与密码，请保存并应用`, false);
}

function randomizeAccount(a: User) {
  a.Name = randomUsername(a);
  a.Password = random();
  shown.value[rowKey(a)] = true;
  setFeedback(`已重新随机生成账号 ${a.Name} 与密码`, false);
}

async function copyText(text: string, label = "已复制") {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    setFeedback(label, false);
  } catch {
    setFeedback("复制失败，请手动选中复制", true);
  }
}

function parseExternalOrigin(raw: string): string | null {
  try {
    const parsed = new URL(raw.trim());
    if (
      parsed.protocol !== "https:" ||
      parsed.username ||
      parsed.password ||
      parsed.pathname !== "/" ||
      parsed.search ||
      parsed.hash
    ) {
      return null;
    }
    const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if (
      !host ||
      checkLoopbackHostname(host) ||
      host === "0.0.0.0" ||
      host === "::" ||
      host === "[::]"
    ) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

function manageSubscription(a: User, rotate = false) {
  if (!a.ID) return;
  if (location.protocol !== "https:" || isLoopbackHost) {
    const saved =
      (subscription.value?.id === a.ID && subscription.value.originInput) ||
      externalOrigin.value ||
      "";
    if (!saved || !parseExternalOrigin(saved)) {
      subscription.value = {
        id: a.ID,
        url: "",
        needOrigin: true,
        originInput: saved,
        rotatePending: rotate,
      };
      return;
    }
    return finishSubscription(a, saved, rotate);
  }
  return finishSubscription(a, location.origin, rotate);
}

function finishSubscription(a: User, rawOrigin: string, rotate: boolean) {
  if (!a.ID) return;
  const origin = parseExternalOrigin(rawOrigin);
  if (!origin) {
    setFeedback(
      "请输入完整外部 HTTPS 地址（非本机回环），例如 https://panel.example.org:8888",
      true,
    );
    return;
  }
  if (
    rotate &&
    !confirm(
      "重置此账号的订阅链接？旧链接会立即失效，已下载的节点仍使用当前账号口令。",
    )
  ) {
    return;
  }
  job(rotate ? "重置订阅链接" : "生成 Clash 订阅", async () => {
    const path = await api(
      "subscription/" +
        (rotate ? "reset" : "get") +
        "?id=" +
        encodeURIComponent(a.ID!),
    );
    externalOrigin.value = origin;
    const url = new URL(path, origin).href;
    subscription.value = {
      id: a.ID!,
      url,
      needOrigin: false,
      originInput: origin,
    };
    if (
      rotate &&
      exportBox.value?.format === "singbox" &&
      (exportBox.value.accountId === a.ID ||
        exportBox.value.accountName === a.Name)
    ) {
      exportBox.value = null;
    }
    await copyText(
      url,
      rotate ? "已重置并复制新订阅链接" : "已复制 Clash 订阅链接",
    );
  });
}

function openExport(
  a: User,
  proto: "https" | "quic" = "https",
  format: "generic" | "singbox" = "generic",
  opts?: { tun?: boolean; origin?: string; host?: string },
) {
  const sameBox = a.ID
    ? exportBox.value?.accountId === a.ID
    : exportBox.value?.accountName === a.Name;
  const tun = opts?.tun ?? (sameBox ? exportBox.value?.tun !== false : true);
  const host = opts?.host ?? (sameBox ? exportBox.value?.host || "" : "");
  const resolvedOrigin =
    format === "singbox"
      ? opts?.origin !== undefined
        ? opts.origin
        : externalOrigin.value
      : "";
  job("生成配置", async () => {
    const params = new URLSearchParams({
      name: a.Name,
      proto,
      format,
    });
    if (host) params.set("host", host);
    if (format === "singbox") {
      params.set("tun", tun ? "1" : "0");
      if (resolvedOrigin) params.set("origin", resolvedOrigin);
    }
    const data = await api("export?" + params.toString());
    exportBox.value = {
      accountId: a.ID,
      accountName: a.Name,
      format,
      tun,
      originInput:
        resolvedOrigin ||
        (sameBox ? exportBox.value?.originInput : "") ||
        externalOrigin.value ||
        "",
      ...data,
    };
  });
}

function applySingboxOrigin(a: User) {
  if (!exportBox.value) return;
  const origin = parseExternalOrigin(exportBox.value.originInput || "");
  if (!origin) {
    setFeedback(
      "请输入完整外部 HTTPS 地址（非本机回环），例如 https://panel.example.org:8888",
      true,
    );
    return;
  }
  externalOrigin.value = origin;
  openExport(a, exportBox.value.proto, "singbox", {
    tun: exportBox.value.tun !== false,
    host: exportBox.value.host,
    origin,
  });
}

function downloadExportJSON() {
  if (!exportBox.value) return;
  const isSingbox = exportBox.value.format === "singbox";
  const payload = isSingbox
    ? exportBox.value.singbox
    : {
        listen: exportBox.value.listen,
        proxy: exportBox.value.proxy,
      };
  if (!payload) return;
  const link = document.createElement("a");
  link.href = URL.createObjectURL(
    new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" }),
  );
  const hostSuffix =
    exportBox.value.domains &&
    exportBox.value.domains.length > 1 &&
    exportBox.value.host
      ? `-${exportBox.value.host}`
      : "";
  link.download = isSingbox
    ? `${exportBox.value.accountName}${hostSuffix}-singbox-${exportBox.value.proto}.json`
    : `${exportBox.value.accountName}${hostSuffix}-${exportBox.value.proto}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  setFeedback("配置包含账号口令，请妥善保管", false);
}

function copyExportJSON() {
  if (!exportBox.value?.singbox) return;
  copyText(
    JSON.stringify(exportBox.value.singbox, null, 2),
    "已复制 sing-box JSON 配置",
  );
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
  if (!s) return "";
  const d = new Date(s);
  return Number.isNaN(+d) ? "" : d.toISOString();
}

function zip(e: Event, target?: DomainSite | null) {
  const input = e.target as HTMLInputElement;
  const f = file(e);
  if (!f) return;
  const isHTML = /\.(html?|xhtml)$/i.test(f.name) || f.type === "text/html";
  job(
    isHTML ? "上传网页" : "解压",
    async () => {
      try {
        const id = await api(isHTML ? "bundle?type=html" : "bundle", f);
        if (target) {
          target.Bundle = id;
        } else {
          c.value.Bundle = id;
        }
      } catch (err) {
        input.value = "";
        throw err;
      }
      return target
        ? `已为 ${target.Domain} 暂存 ${f.name}，请保存并应用`
        : `已暂存 ${f.name}，请保存并应用`;
    },
    "",
  );
}

function requestCert(dns: boolean) {
  if (!flushPendingExtraDomain()) return;
  if (duplicateExtraDomain.value) {
    setFeedback(
      `主服务域名与附加域名 ${duplicateExtraDomain.value} 重复，请先修改或移除重复项`,
      true,
    );
    return;
  }
  job(
    dns ? "提交 DNS 签发" : "证书校验中",
    async () => {
      const dom = (c.value.Domain || "").trim().toLowerCase();
      c.value.Domain = dom;
      const domains = allDomains.value;
      if (!dom || !domains.length)
        throw Error("请先在「代理与账号」中填写域名");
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
          Domains: domains,
          Email: mail.value.trim(),
          Provider:
            provider.value === "other" ? extra.value.trim() : provider.value,
          Wildcard: wild.value,
          Credentials: creds,
        });
        task.value = t;
        schedulePoll(t.id);
        return domains.length > 1
          ? `已启动多域名（${domains.length} 个）DNS 证书签发，可继续浏览页面`
          : "DNS 证书签发已在后台启动，可继续浏览页面";
      }
      const v = await api("cert", {
        Domain: dom,
        Domains: domains,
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
      await syncMeta();
    },
    `核心已${label}`,
  );
}
</script>
<template>
  <!-- ==================== Precision Vault Login ==================== -->
  <div v-if="!state" class="entry">
    <div class="login-grid-bg" aria-hidden="true"></div>

    <form @submit.prevent="login" class="login-card">
      <div class="login-head">
        <div class="brand-lockup">
          <span class="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 28 28" fill="none">
              <rect
                x="1.5"
                y="1.5"
                width="25"
                height="25"
                rx="7.5"
                stroke="currentColor"
                stroke-width="1.6"
              />
              <path
                d="M9 19V9l10 10V9"
                stroke="currentColor"
                stroke-width="2.2"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
          </span>
          <div class="brand-text">
            <span class="brand-name">n-ui</span>
            <span class="login-sub">网关与站点管理控制台</span>
          </div>
        </div>

        <div
          class="mode-switch"
          role="group"
          aria-label="深浅色切换"
          :title="themeTitle"
        >
          <button
            type="button"
            class="mode-btn"
            :class="{ 'is-active': !isDark }"
            :aria-pressed="!isDark"
            title="浅色模式"
            aria-label="浅色模式"
            @click="chooseTheme(false)"
          >
            <Sun aria-hidden="true" />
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
            <Moon aria-hidden="true" />
          </button>
        </div>
      </div>

      <div v-if="plainRemote" class="login-alert bad" role="alert">
        <ShieldAlert aria-hidden="true" />
        <span>当前为明文 HTTP 连接，仅建议在隔离内网登录，公网请使用 HTTPS。</span>
      </div>

      <div
        v-if="notice"
        class="login-alert"
        :class="{ bad: failed }"
        role="alert"
      >
        <AlertCircle v-if="failed" aria-hidden="true" />
        <ShieldCheck v-else aria-hidden="true" />
        <span>{{ notice }}</span>
      </div>

      <div class="login-fields">
        <div class="field-group">
          <label class="field-label" for="login-user">管理员用户名</label>
          <div class="input-box">
            <UserIcon class="input-ico" aria-hidden="true" />
            <input
              id="login-user"
              type="text"
              autocomplete="username"
              autocapitalize="off"
              spellcheck="false"
              v-model="loginUsername"
              placeholder="请输入管理员用户名"
              required
            />
          </div>
        </div>

        <div class="field-group">
          <label class="field-label" for="login-pwd">管理员密码</label>
          <div class="input-box">
            <Lock class="input-ico" aria-hidden="true" />
            <input
              id="login-pwd"
              :type="loginPwdShown ? 'text' : 'password'"
              autocomplete="current-password"
              v-model="password"
              placeholder="请输入管理员密码"
              required
            />
            <button
              type="button"
              class="pwd-eye"
              :title="loginPwdShown ? '隐藏密码' : '显示密码'"
              :aria-label="loginPwdShown ? '隐藏密码' : '显示密码'"
              @click="loginPwdShown = !loginPwdShown"
            >
              <EyeOff v-if="loginPwdShown" aria-hidden="true" />
              <Eye v-else aria-hidden="true" />
            </button>
          </div>
        </div>

        <div v-if="needTotp" class="field-group">
          <label class="field-label" for="login-totp">两步验证码（6 位数字）</label>
          <div class="input-box">
            <ShieldCheck class="input-ico" aria-hidden="true" />
            <input
              id="login-totp"
              class="mono-otp"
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

        <button type="submit" class="primary login-submit" :disabled="!!busy">
          <span>{{ busy ? busy + "…" : "登录" }}</span>
          <ArrowRight aria-hidden="true" />
        </button>
      </div>

      <div class="login-foot">
        <span
          class="conn-chip"
          :class="isSecureContextUI ? 'ok' : plainRemote ? 'danger' : 'info'"
        >
          <span class="dot" aria-hidden="true"></span>
          {{
            isSecureContextUI
              ? "HTTPS 加密通道"
              : plainRemote
                ? "明文 HTTP"
                : "本机回环入口"
          }}
        </span>
        <span class="login-hint">终端可通过 sudo navie user 查看账号</span>
      </div>
    </form>
  </div>

  <!-- ==================== Operations Console Shell ==================== -->
  <div class="shell" v-else>
    <aside>
      <div class="aside-top">
        <div
          class="brand-lockup"
          :title="
            sidebarCollapsed
              ? `n-ui v${state.panelVersion || ''}`
              : undefined
          "
        >
          <span class="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 28 28" fill="none">
              <rect
                x="1.5"
                y="1.5"
                width="25"
                height="25"
                rx="7.5"
                stroke="currentColor"
                stroke-width="1.6"
              />
              <path
                d="M9 19V9l10 10V9"
                stroke="currentColor"
                stroke-width="2.2"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
          </span>
          <span class="brand-name">n-ui</span>
          <span v-if="state.panelVersion" class="brand-ver mono"
            >v{{ state.panelVersion }}</span
          >
        </div>
      </div>

      <nav aria-label="主导航">
        <button
          v-for="(t, i) in tabs"
          :key="t"
          type="button"
          :class="{ chosen: page === i }"
          :aria-current="page === i ? 'page' : undefined"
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
              <Sun aria-hidden="true" />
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
              <Moon aria-hidden="true" />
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
            <PanelLeftOpen v-if="sidebarCollapsed" aria-hidden="true" />
            <PanelLeftClose v-else aria-hidden="true" />
          </button>
        </div>
        <button type="button" class="logout-btn" title="退出登录" @click="logout">
          <LogOut aria-hidden="true" />
          <span class="nav-label">退出登录</span>
        </button>
      </footer>
    </aside>

    <main>
      <header class="page-head">
        <div class="head-title">
          <h1>{{ tabs[page] }}</h1>
          <span class="pill info">{{ state.accessMode }}</span>
          <span v-if="dirty" class="pill warn">有未应用修改</span>
        </div>
        <div class="row head-actions">
          <button type="button" class="icon-btn" @click="refresh" title="刷新" aria-label="刷新">
            <RefreshCw aria-hidden="true" />
          </button>
          <button
            type="button"
            class="primary"
            :disabled="!!busy || (!dirty && state.running)"
            @click="apply"
          >
            <Check aria-hidden="true" />
            <span>{{ dirty ? "保存并应用" : "应用配置" }}</span>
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
        <div class="note-inner">
          <span>{{ busy ? busy + "…" : notice }}</span>
          <button
            v-if="!busy && notice"
            type="button"
            class="note-close"
            aria-label="关闭提示"
            @click="setFeedback('', false)"
          >
            <X aria-hidden="true" />
          </button>
        </div>
      </div>

      <fieldset :disabled="!!busy">
        <!-- ==================== Page 0: Overview Cockpit ==================== -->
        <template v-if="page === 0">
          <section class="hero">
            <div class="hero-main">
              <div class="hero-status">
                <span class="status-dot" :class="'is-' + coreStatusClass"></span>
                <span class="pill" :class="coreStatusClass">{{
                  coreStatusText
                }}</span>
                <span v-if="state.config.Domain" class="mono-chip">
                  {{ state.config.Domain }}:{{ state.config.Port }}
                </span>
                <span
                  v-if="state.config.ExtraDomains?.length"
                  class="pill info"
                >
                  +{{ state.config.ExtraDomains.length }} 附加域名
                </span>
                <span class="pill muted">
                  {{ state.config.QUIC ? "HTTP/3 (QUIC)" : "HTTP/2" }}
                </span>
                <span
                  class="pill"
                  :class="state.config.TLSMin === 'tls1.3' ? 'ok' : 'muted'"
                >
                  {{
                    state.config.TLSMin === "tls1.3"
                      ? "仅 TLS 1.3"
                      : "TLS 1.2 / 1.3"
                  }}
                </span>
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
              <p class="hero-desc">
                {{
                  state.config.Domain
                    ? `当前由 ${state.version || "代理核心"} 提供服务，已启用 ${activeCount} 个有效代理账号。`
                    : "先安装代理核心，再配置服务域名、代理账号与伪装站点。"
                }}
              </p>
            </div>
            <div class="hero-actions">
              <button
                type="button"
                class="primary"
                @click="page = state.version ? 1 : 4"
              >
                <span>{{ state.version ? "配置代理" : "安装核心" }}</span>
                <ArrowRight aria-hidden="true" />
              </button>
              <button
                v-if="state.version && !state.running"
                type="button"
                :disabled="!!task?.running"
                @click="coreAction('start', '启动')"
              >
                <Play aria-hidden="true" />启动核心
              </button>
              <button
                v-else-if="state.version && state.running"
                type="button"
                :disabled="!!task?.running"
                @click="coreAction('restart', '重启')"
              >
                <RotateCcw aria-hidden="true" />重启核心
              </button>
            </div>
          </section>

          <div class="grid">
            <div class="card kpi">
              <div class="kpi-head">
                <Activity class="kpi-ico accent" aria-hidden="true" />
                <span class="kpi-title">面板运行时间</span>
                <span class="kpi-meta mono">v{{ state.panelVersion }}</span>
              </div>
              <div class="kpi-val">
                <strong class="kpi-num">{{ state.uptime }}</strong>
              </div>
              <p class="kpi-note">管理面板持续在线时长</p>
            </div>

            <div class="card kpi">
              <div class="kpi-head">
                <Users class="kpi-ico" aria-hidden="true" />
                <span class="kpi-title">有效代理账号</span>
                <span class="kpi-meta">{{ activeRatio }}%</span>
              </div>
              <div class="kpi-val">
                <strong class="kpi-num">{{ activeCount }}</strong>
                <span class="kpi-unit">/ {{ totalCount }} 个</span>
              </div>
              <div class="meter" aria-hidden="true">
                <div
                  class="meter-fill accent"
                  :style="{ width: activeRatio + '%' }"
                ></div>
              </div>
            </div>

            <div class="card kpi">
              <div class="kpi-head">
                <ShieldCheck class="kpi-ico" aria-hidden="true" />
                <span class="kpi-title">TLS 证书到期</span>
                <span class="kpi-meta" v-if="!Number.isNaN(days)">
                  {{
                    days > 0
                      ? `剩余 ${days} 天`
                      : days === 0
                        ? "今日到期"
                        : "已过期"
                  }}
                </span>
              </div>
              <div class="kpi-val">
                <strong
                  class="pill-lg"
                  :class="[
                    certBadgeClass,
                    { bad: !Number.isNaN(days) && days <= 30 },
                  ]"
                >
                  {{ state.expiry || "未检测到" }}
                </strong>
              </div>
              <div class="meter" aria-hidden="true">
                <div
                  class="meter-fill"
                  :class="certBadgeClass"
                  :style="{ width: certRatio + '%' }"
                ></div>
              </div>
            </div>

            <div class="card kpi">
              <div class="kpi-head">
                <Server class="kpi-ico" aria-hidden="true" />
                <span class="kpi-title">端口就绪状态</span>
                <span class="kpi-meta">{{
                  state.config.QUIC ? "TCP+UDP" : "TCP"
                }}</span>
              </div>
              <div class="kpi-val">
                <strong class="kpi-num">{{ portSummary.free }}</strong>
                <span class="kpi-unit">/ {{ portSummary.total }} 就绪</span>
              </div>
              <p class="kpi-note">
                {{
                  portSummary.free === portSummary.total
                    ? "关键监听端口均无外部冲突"
                    : "存在外部已占用端口，请核对下方列表"
                }}
              </p>
            </div>
          </div>

          <div class="overview-split">
            <section>
              <div class="card-head">
                <h3><Server aria-hidden="true" />服务信息</h3>
                <span
                  class="pill"
                  :class="state.config.QUIC ? 'info' : 'muted'"
                >
                  {{ state.config.QUIC ? "HTTP/3 (QUIC)" : "HTTP/2" }}
                </span>
              </div>
              <div class="line">
                <span>面板版本</span>
                <span class="kv-val mono">{{ state.panelVersion }}</span>
              </div>
              <div class="line">
                <span>核心版本</span>
                <span class="kv-val mono">{{ state.version || "未安装" }}</span>
              </div>
              <div class="line">
                <span>TLS 握手协议</span>
                <span class="kv-val mono">{{
                  state.config.TLSMin === "tls1.3"
                    ? "仅 TLS 1.3"
                    : "TLS 1.2 + TLS 1.3"
                }}</span>
              </div>
              <div class="line">
                <span>管理员账号</span>
                <div class="row">
                  <code class="mono">{{ state.adminUser || "admin" }}</code>
                  <span v-if="state.defaultAdminUser" class="pill warn">默认</span>
                </div>
              </div>
              <div class="line">
                <span>面板路径</span>
                <code class="mono">{{ state.panelPath || "/" }}</code>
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
                    class="mono"
                    :class="
                      ok
                        ? 'ok-tag'
                        : isCoreOwnPort(p, false)
                          ? 'info-tag'
                          : 'bad-tag'
                    "
                    >{{ p }}
                    {{
                      ok
                        ? "可用"
                        : isCoreOwnPort(p, false)
                          ? "监听中"
                          : "已占用"
                    }}</b
                  >
                </div>
              </div>
              <div class="line">
                <span>UDP 端口 (QUIC)</span>
                <div class="row">
                  <b
                    v-for="(ok, p) in state.udpPorts"
                    :key="'udp-' + p"
                    class="mono"
                    :class="
                      ok
                        ? 'ok-tag'
                        : isCoreOwnPort(p, true)
                          ? 'info-tag'
                          : 'bad-tag'
                    "
                    >{{ p }}
                    {{
                      ok
                        ? "可用"
                        : isCoreOwnPort(p, true)
                          ? "监听中"
                          : "已占用"
                    }}</b
                  >
                </div>
              </div>
              <div class="line">
                <span>最近操作</span>
                <span class="kv-val muted">{{ state.last || "暂无操作" }}</span>
              </div>
            </section>

            <section>
              <div class="card-head">
                <h3><ShieldCheck aria-hidden="true" />安全与就绪自检</h3>
                <span class="pill muted">
                  {{ readinessChecks.filter((x) => x.ok).length }} /
                  {{ readinessChecks.length }}
                </span>
              </div>
              <div class="check-list">
                <div
                  v-for="item in readinessChecks"
                  :key="item.label"
                  class="check-item"
                >
                  <CheckCircle2
                    v-if="item.ok"
                    class="check-ico ok"
                    aria-hidden="true"
                  />
                  <AlertCircle
                    v-else
                    class="check-ico warn"
                    aria-hidden="true"
                  />
                  <div class="check-body">
                    <div class="check-title">{{ item.label }}</div>
                    <div class="check-hint">{{ item.hint }}</div>
                  </div>
                  <button
                    v-if="!item.ok"
                    type="button"
                    class="btn-sm"
                    @click="page = item.tab"
                  >
                    {{ item.action }}
                  </button>
                </div>
              </div>
            </section>
          </div>
        </template>

        <!-- ==================== Page 1: Proxy & Accounts ==================== -->
        <template v-if="page === 1">
          <section>
            <div class="card-head">
              <h3><Server aria-hidden="true" />代理入口</h3>
              <span class="pill info">{{
                c.ExtraDomains?.length
                  ? `多域名 (${1 + c.ExtraDomains.length}) · 多账号`
                  : "单站多账号"
              }}</span>
            </div>
            <div class="pair">
              <label
                >主服务域名<input
                  v-model.trim="c.Domain"
                  :class="{ 'is-invalid': !!duplicateExtraDomain }"
                  placeholder="site.example.com"
                />
                <span v-if="duplicateExtraDomain" class="field-msg bad"
                  >主服务域名与附加域名 {{ duplicateExtraDomain }} 重复，请修改或移除重复项</span
                >
              </label>
              <label
                >HTTPS 端口<input
                  type="number"
                  min="1"
                  max="65535"
                  v-model.number="c.Port"
              /></label>
            </div>

            <div class="extra-domains-box field-cell">
              <label for="extra-domain-input"
                >附加域名（可选，最多 9 个，可分别配置不同伪装网站）</label
              >
              <div class="row input-group">
                <input
                  id="extra-domain-input"
                  v-model.trim="extraDomainInput"
                  placeholder="node2.example.org"
                  @keydown.enter.prevent="addExtraDomain"
                />
                <button
                  type="button"
                  :disabled="!extraDomainInput.trim()"
                  @click="addExtraDomain"
                >
                  <Plus aria-hidden="true" />添加域名
                </button>
              </div>
              <div v-if="c.ExtraDomains?.length" class="domain-chips">
                <div
                  v-for="(ed, idx) in c.ExtraDomains as DomainSite[]"
                  :key="ed.Domain"
                  class="domain-chip"
                >
                  <span class="mono">{{ ed.Domain }}</span>
                  <span
                    class="pill"
                    :class="
                      ed.Mode && ed.Mode !== 'inherit' ? 'info' : 'muted'
                    "
                    >{{ extraSiteModeLabel(ed.Mode) }}</span
                  >
                  <button
                    type="button"
                    class="btn-xs"
                    @click="openExtraSiteConfig(ed.Domain)"
                  >
                    配置网站
                  </button>
                  <button
                    type="button"
                    class="icon-btn-xs"
                    :aria-label="'删除附加域名 ' + ed.Domain"
                    title="移除该域名"
                    @click="removeExtraDomain(idx)"
                  >
                    <X aria-hidden="true" />
                  </button>
                </div>
              </div>
            </div>

            <label
              >TLS 握手协议版本<select v-model="c.TLSMin">
                <option value="tls1.2">
                  TLS 1.2 + TLS 1.3（默认兼容，优先协商 TLS 1.3）
                </option>
                <option value="tls1.3">
                  仅 TLS 1.3（强制使用 TLS 1.3 握手，拒绝 TLS 1.2 及以下）
                </option>
              </select></label
            >

            <label class="toggle-row">
              <input type="checkbox" class="switch" v-model="c.QUIC" />
              <span
                >启用 HTTP/3 (QUIC)
                协议（需放行同端口 UDP，关闭后仅使用 HTTP/1.1 + HTTP/2）</span
              >
            </label>
            <p class="hint">
              保留原站可选 8443 并配合 DNS 证书。443 自动证书支持不同根域名；非 443 端口需单张证书覆盖全部域名。附加域名默认复用主站，也可在「网站部署」各自设置独立页面。
            </p>
          </section>

          <section>
            <div class="card-head">
              <h3><Users aria-hidden="true" />代理账号</h3>
              <div class="row">
                <button
                  type="button"
                  title="新增一条包含随机用户名与密码的代理账号"
                  @click="addRandom"
                >
                  <Shuffle aria-hidden="true" />随机生成账号
                </button>
                <button type="button" class="primary" @click="add">
                  <Plus aria-hidden="true" />添加账号
                </button>
              </div>
            </div>
            <p class="hint">
              未设置有效账号时仅提供伪装网站。停用或到期后拒绝新连接，已有连接自然结束；时间均按本地时区解析。
            </p>
            <div v-if="!c.Accounts?.length" class="empty-state">
              <p>当前尚未创建代理账号。</p>
              <div class="row">
                <button type="button" class="primary" @click="addRandom">
                  <Shuffle aria-hidden="true" />随机生成账号
                </button>
                <button type="button" @click="add">
                  <Plus aria-hidden="true" />创建第一个代理账号
                </button>
              </div>
            </div>
            <div v-else class="account-list">
              <div
                v-for="(a, i) in c.Accounts as User[]"
                :key="rowKey(a)"
                class="account-item"
              >
                <div class="account-head">
                  <div class="account-id">
                    <span
                      class="status-dot"
                      :class="
                        active(a) ? 'is-ok' : a.Enabled ? 'is-warn' : 'is-muted'
                      "
                    ></span>
                    <strong>{{ a.Name || "未命名账号" }}</strong>
                    <span v-if="a.Remark" class="account-remark">{{
                      a.Remark
                    }}</span>
                    <span
                      class="pill"
                      :class="
                        active(a) ? 'ok' : a.Enabled ? 'warn' : 'muted'
                      "
                      >{{
                        active(a) ? "有效" : a.Enabled ? "已到期" : "禁用"
                      }}</span
                    >
                  </div>
                  <div class="row">
                    <label class="toggle-row compact">
                      <input
                        type="checkbox"
                        class="switch"
                        v-model="a.Enabled"
                        :aria-label="'启用账号 ' + (a.Name || i + 1)"
                      />
                    </label>
                    <button
                      type="button"
                      class="btn-sm"
                      title="同时随机生成该账号的用户名和密码"
                      @click="randomizeAccount(a)"
                    >
                      <Shuffle aria-hidden="true" />随机账密
                    </button>
                    <button
                      type="button"
                      class="btn-sm"
                      :disabled="dirty || !a.ID || !active(a)"
                      :title="a.ID ? '复制此账号的订阅地址' : '请先保存账号'"
                      @click="manageSubscription(a)"
                    >
                      <Link2 aria-hidden="true" />复制 Clash 订阅
                    </button>
                    <button
                      type="button"
                      class="btn-sm"
                      :disabled="dirty || !active(a)"
                      @click="openExport(a, 'https')"
                    >
                      <QrCode aria-hidden="true" />分享 / 导出
                    </button>
                    <button
                      type="button"
                      class="icon-btn danger-btn"
                      title="删除"
                      aria-label="删除账号"
                      @click="c.Accounts.splice(i, 1)"
                    >
                      <Trash2 aria-hidden="true" />
                    </button>
                  </div>
                </div>

                <div class="pair">
                  <div class="field-cell">
                    <label :for="'acct-user-' + rowKey(a)">用户名</label>
                    <div class="row input-group">
                      <input
                        :id="'acct-user-' + rowKey(a)"
                        class="mono"
                        v-model.trim="a.Name"
                        :class="{ 'is-invalid': !!accountNameIssue(a, i) }"
                        placeholder="输入或点右侧随机生成"
                      />
                      <button
                        type="button"
                        class="icon-btn"
                        title="复制账号名"
                        aria-label="复制账号名"
                        :disabled="!a.Name"
                        @click="copyText(a.Name, '已复制账号用户名')"
                      >
                        <Copy aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        class="icon-btn"
                        title="随机账号名"
                        aria-label="随机账号名"
                        @click="a.Name = randomUsername(a)"
                      >
                        <Shuffle aria-hidden="true" />
                      </button>
                    </div>
                    <span
                      v-if="accountNameIssue(a, i)"
                      class="field-msg bad"
                      >{{ accountNameIssue(a, i) }}</span
                    >
                  </div>
                  <label
                    >备注（可选）<input
                      v-model.trim="a.Remark"
                      placeholder="如：手机 / 家用"
                  /></label>
                  <div class="field-cell">
                    <label :for="'acct-pwd-' + rowKey(a)"
                      >密码 · 至少 12 位</label
                    >
                    <div class="row input-group">
                      <input
                        :id="'acct-pwd-' + rowKey(a)"
                        :type="shown[rowKey(a)] ? 'text' : 'password'"
                        class="mono"
                        v-model="a.Password"
                        autocomplete="new-password"
                        placeholder="留空保留原密码"
                      />
                      <button
                        type="button"
                        class="icon-btn"
                        :title="shown[rowKey(a)] ? '隐藏密码' : '显示密码'"
                        :aria-label="shown[rowKey(a)] ? '隐藏密码' : '显示密码'"
                        @click="shown[rowKey(a)] = !shown[rowKey(a)]"
                      >
                        <EyeOff v-if="shown[rowKey(a)]" aria-hidden="true" />
                        <Eye v-else aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        class="icon-btn"
                        title="复制密码"
                        aria-label="复制密码"
                        :disabled="!a.Password"
                        @click="copyText(a.Password, '已复制账号密码')"
                      >
                        <Copy aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        class="icon-btn"
                        title="随机密码"
                        aria-label="随机密码"
                        @click="
                          a.Password = random();
                          shown[rowKey(a)] = true;
                        "
                      >
                        <Shuffle aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                  <label
                    >到期时间<input
                      type="datetime-local"
                      :value="local(a.Expires)"
                      @input="a.Expires = time($event)"
                      @change="a.Expires = time($event)"
                  /></label>
                </div>

                <div v-if="!active(a) && a.ID && !dirty" class="row" style="margin-top: 8px">
                  <button
                    type="button"
                    class="btn-sm"
                    @click="manageSubscription(a, true)"
                  >
                    重置此账号订阅链接
                  </button>
                </div>

                <!-- Inline Subscription Drawer (replaces native window.prompt) -->
                <div
                  v-if="subscription && subscription.id === a.ID && !dirty"
                  class="inset-panel"
                >
                  <div class="line">
                    <strong class="inset-title">Clash 远程订阅</strong>
                    <button
                      type="button"
                      class="icon-btn"
                      title="关闭"
                      aria-label="关闭订阅面板"
                      @click="subscription = null"
                    >
                      <X aria-hidden="true" />
                    </button>
                  </div>
                  <template v-if="subscription.needOrigin">
                    <p class="hint">
                      当前为本机回环或明文入口，请输入客户端可访问的外部面板 HTTPS 地址（含外部端口）：
                    </p>
                    <div class="row input-group">
                      <input
                        type="url"
                        class="mono"
                        v-model.trim="subscription.originInput"
                        placeholder="https://panel.example.org:8888"
                      />
                      <button
                        type="button"
                        class="primary"
                        @click="
                          finishSubscription(
                            a,
                            subscription.originInput || '',
                            !!subscription.rotatePending,
                          )
                        "
                      >
                        生成并复制
                      </button>
                    </div>
                  </template>
                  <template v-else>
                    <label
                      >此账号的 Clash 订阅地址
                      <input
                        class="mono"
                        readonly
                        :value="subscription.url"
                        @focus="($event.target as HTMLInputElement).select()"
                      />
                    </label>
                    <p class="hint">
                      在 Clash Verge Rev 的「订阅」中导入此地址（需 Mihomo v1.19.36 或更新版本）。
                    </p>
                    <div class="row">
                      <button
                        type="button"
                        class="primary"
                        @click="copyText(subscription.url, '已复制订阅链接')"
                      >
                        <Copy aria-hidden="true" />复制地址
                      </button>
                      <button
                        type="button"
                        @click="manageSubscription(a, true)"
                      >
                        重置链接
                      </button>
                    </div>
                  </template>
                </div>

                <!-- Inline Share & QR Drawer -->
                <div
                  v-if="
                    exportBox &&
                    !dirty &&
                    (a.ID
                      ? exportBox.accountId === a.ID
                      : exportBox.accountName === a.Name)
                  "
                  class="inset-panel"
                >
                  <div class="line">
                    <div class="share-controls">
                      <div class="seg-tabs" role="tablist" aria-label="客户端格式">
                        <button
                          type="button"
                          :class="{ primary: exportBox.format !== 'singbox' }"
                          @click="openExport(a, exportBox.proto, 'generic')"
                        >
                          通用客户端
                        </button>
                        <button
                          type="button"
                          :class="{ primary: exportBox.format === 'singbox' }"
                          @click="openExport(a, exportBox.proto, 'singbox')"
                        >
                          sing-box
                        </button>
                      </div>
                      <div class="seg-tabs" role="tablist" aria-label="传输协议">
                        <button
                          type="button"
                          :class="{ primary: exportBox.proto === 'https' }"
                          @click="openExport(a, 'https', exportBox.format)"
                        >
                          HTTPS (H2)
                        </button>
                        <button
                          type="button"
                          :class="{ primary: exportBox.proto === 'quic' }"
                          :disabled="!state.config.QUIC"
                          @click="openExport(a, 'quic', exportBox.format)"
                        >
                          QUIC (H3)
                        </button>
                      </div>
                      <select
                        v-if="exportBox.domains && exportBox.domains.length > 1"
                        class="share-host-select mono"
                        aria-label="导出域名"
                        :value="exportBox.host"
                        @change="
                          openExport(a, exportBox.proto, exportBox.format, {
                            host: ($event.target as HTMLSelectElement).value,
                          })
                        "
                      >
                        <option
                          v-for="dom in exportBox.domains"
                          :key="dom"
                          :value="dom"
                        >
                          {{ dom }}
                        </option>
                      </select>
                    </div>
                    <button
                      type="button"
                      class="icon-btn"
                      title="关闭"
                      aria-label="关闭分享面板"
                      @click="exportBox = null"
                    >
                      <X aria-hidden="true" />
                    </button>
                  </div>

                  <!-- Generic Client Export -->
                  <div v-if="exportBox.format !== 'singbox'" class="share-body">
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
                        fill="#111827"
                      />
                    </svg>
                    <div v-else class="qr-fallback">
                      {{ exportBox.qrError || "内容过长，未生成二维码" }}
                    </div>
                    <div class="share-info">
                      <label
                        >客户端分享链接（{{ exportBox.proto.toUpperCase() }}）
                        <input
                          type="text"
                          class="mono"
                          :value="exportBox.uri"
                          readonly
                        />
                      </label>
                      <div class="row">
                        <button
                          type="button"
                          class="primary"
                          @click="copyText(exportBox.uri || '', '已复制分享链接')"
                        >
                          <Copy aria-hidden="true" />复制链接
                        </button>
                        <button type="button" @click="downloadExportJSON">
                          <Download aria-hidden="true" />下载 JSON
                        </button>
                      </div>
                    </div>
                  </div>

                  <!-- sing-box 1.13+ Export (QR Remote Profile + Offline JSON) -->
                  <div v-else class="share-body">
                    <svg
                      v-if="!exportBox.needOrigin && exportBox.qr && exportBox.qr.length"
                      class="qr"
                      :viewBox="`0 0 ${exportBox.qr.length + 8} ${exportBox.qr.length + 8}`"
                      shape-rendering="crispEdges"
                      aria-label="sing-box 分享二维码"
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
                        fill="#111827"
                      />
                    </svg>
                    <div v-else class="qr-fallback">
                      {{
                        exportBox.needOrigin
                          ? "填写外部 HTTPS 地址后生成 sing-box 扫码二维码"
                          : exportBox.qrError || "内容过长，未生成二维码"
                      }}
                    </div>
                    <div class="share-info">
                      <template v-if="exportBox.needOrigin">
                        <div class="field-cell" style="margin: 0 0 10px">
                          <label :for="'sb-origin-' + rowKey(a)"
                            >外部面板 HTTPS 地址（用于 sing-box 扫码导入）</label
                          >
                          <div class="row input-group">
                            <input
                              :id="'sb-origin-' + rowKey(a)"
                              type="url"
                              class="mono"
                              v-model.trim="exportBox.originInput"
                              placeholder="https://panel.example.org:8888"
                            />
                            <button
                              type="button"
                              class="primary"
                              @click="applySingboxOrigin(a)"
                            >
                              生成二维码
                            </button>
                          </div>
                        </div>
                        <p class="hint">
                          官方 sing-box 客户端（1.13+）扫码需通过外部 HTTPS 地址拉取远程配置；下方的 JSON 下载与复制无需外部地址，可离线直接使用。
                        </p>
                      </template>
                      <template v-else>
                        <label
                          >sing-box 扫码导入链接（{{ exportBox.proto.toUpperCase() }}）
                          <input
                            type="text"
                            class="mono"
                            :value="exportBox.uri"
                            readonly
                            @focus="($event.target as HTMLInputElement).select()"
                          />
                        </label>
                        <label
                          >sing-box 远程配置 JSON 地址
                          <input
                            type="text"
                            class="mono"
                            :value="exportBox.remoteUrl"
                            readonly
                            @focus="($event.target as HTMLInputElement).select()"
                          />
                        </label>
                        <div class="row share-actions">
                          <button
                            type="button"
                            class="primary"
                            @click="
                              copyText(
                                exportBox.uri || '',
                                '已复制 sing-box 导入链接',
                              )
                            "
                          >
                            <Copy aria-hidden="true" />复制导入链接
                          </button>
                          <button
                            type="button"
                            @click="
                              copyText(
                                exportBox.remoteUrl || '',
                                '已复制远程配置地址',
                              )
                            "
                          >
                            <Link2 aria-hidden="true" />复制配置地址
                          </button>
                          <button
                            v-if="isLoopbackHost || !isSecureContextUI"
                            type="button"
                            @click="exportBox.needOrigin = true"
                          >
                            修改外部地址
                          </button>
                        </div>
                      </template>

                      <label class="toggle-row compact share-tun-toggle">
                        <input
                          type="checkbox"
                          class="switch"
                          :checked="exportBox.tun !== false"
                          @change="
                            openExport(a, exportBox.proto, 'singbox', {
                              tun: ($event.target as HTMLInputElement).checked,
                            })
                          "
                        />
                        <span>包含 TUN 虚拟网卡（手机 / 桌面客户端推荐；关闭后仅开放本地 127.0.0.1:7890 端口）</span>
                      </label>

                      <div class="row share-actions">
                        <button
                          type="button"
                          :class="{ primary: exportBox.needOrigin }"
                          @click="downloadExportJSON"
                        >
                          <Download aria-hidden="true" />下载 sing-box JSON
                        </button>
                        <button type="button" @click="copyExportJSON">
                          <Copy aria-hidden="true" />复制 JSON
                        </button>
                      </div>
                      <p class="hint">
                        请使用支持对应协议出站的 sing-box 1.13+ 构建。Windows 需可加载 libcronet.dll，Linux purego 构建需可加载 libcronet.so。请使用客户端信任的域名证书。
                      </p>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </section>
        </template>

        <!-- ==================== Page 2: Site Deployment ==================== -->
        <template v-if="page === 2">
          <section>
            <div v-if="c.ExtraDomains?.length" class="site-target-bar">
              <span class="site-target-label">配置域名</span>
              <div class="seg-tabs" role="tablist" aria-label="选择网站目标域名">
                <button
                  type="button"
                  :class="{ primary: siteTarget === 'primary' }"
                  @click="siteTarget = 'primary'"
                >
                  主站 · {{ c.Domain || "未填写" }}
                </button>
                <button
                  v-for="ed in c.ExtraDomains as DomainSite[]"
                  :key="ed.Domain"
                  type="button"
                  :class="{ primary: siteTarget === ed.Domain }"
                  @click="siteTarget = ed.Domain"
                >
                  {{ ed.Domain }}
                </button>
              </div>
            </div>

            <!-- Primary domain site configuration -->
            <template v-if="!activeExtraSite">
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
                <div class="browser-frame">
                  <div class="browser-bar" aria-hidden="true">
                    <span class="b-dots"><i></i><i></i><i></i></span>
                    <span class="b-url mono">
                      https://{{ c.Domain || "site.example.com" }}/
                    </span>
                  </div>
                  <div class="preview" :class="c.Site">
                    <span class="preview-kicker">{{
                      c.Site === "studio" ? "林间工作室" : "夜读日志"
                    }}</span>
                    <h2>{{ c.Title }}</h2>
                    <p>{{ c.Description }}</p>
                  </div>
                </div>
              </template>

              <template v-if="c.Mode === 'zip'">
                <label
                  >上传单个 HTML 文件（.html / .htm）或根目录含 index.html 的
                  ZIP 压缩包<input
                    type="file"
                    accept=".html,.htm,.zip,text/html,application/zip"
                    @change="zip($event)"
                  />
                  <span v-if="c.Bundle" class="pill ok" style="margin-top: 8px"
                    >已暂存 {{ c.Bundle.slice(0, 8) }}</span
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
                    class="mono"
                    v-model.trim="c.Upstream"
                    placeholder="http://127.0.0.1:8080 或 https://example.org"
                /></label>
                <p class="hint">
                  支持反代本机服务（如 http://127.0.0.1:8080）或外部 HTTPS
                  网站作为伪装站（如 https://example.org，将自动改写上游 Host
                  头）。
                </p>
              </template>
            </template>

            <!-- Independent site configuration for an extra domain -->
            <template v-else>
              <div class="card-head">
                <h3>
                  <Globe2 aria-hidden="true" />{{ activeExtraSite.Domain }} ·
                  独立站点
                </h3>
                <div class="seg-tabs">
                  <button
                    v-for="(v, k) in {
                      inherit: '复用主站',
                      template: '内置模板',
                      zip: '静态网站',
                      reverse: '反向代理',
                    }"
                    :key="k"
                    type="button"
                    :class="{
                      primary: (activeExtraSite.Mode || 'inherit') === k,
                    }"
                    @click="activeExtraSite.Mode = k as DomainSite['Mode']"
                  >
                    {{ v }}
                  </button>
                </div>
              </div>

              <p
                v-if="!activeExtraSite.Mode || activeExtraSite.Mode === 'inherit'"
                class="hint"
              >
                当前域名默认展示与主域名（{{ c.Domain || "未填写" }}）相同的网站页面。切换到上方「内置模板」「静态网站」或「反向代理」即可为该域名配置完全独立的展示页面。
              </p>

              <template v-if="activeExtraSite.Mode === 'template'">
                <div class="pair">
                  <label
                    >模板<select v-model="activeExtraSite.Site">
                      <option value="studio">林间 · 工作室</option>
                      <option value="journal">夜读 · 日志</option>
                    </select></label
                  >
                  <label
                    >网站标题<input v-model="activeExtraSite.Title"
                  /></label>
                </div>
                <label
                  >正文<textarea v-model="activeExtraSite.Description" rows="4"
                /></label>
                <div class="browser-frame">
                  <div class="browser-bar" aria-hidden="true">
                    <span class="b-dots"><i></i><i></i><i></i></span>
                    <span class="b-url mono">
                      https://{{ activeExtraSite.Domain }}/
                    </span>
                  </div>
                  <div class="preview" :class="activeExtraSite.Site || 'studio'">
                    <span class="preview-kicker">{{
                      (activeExtraSite.Site || "studio") === "studio"
                        ? "林间工作室"
                        : "夜读日志"
                    }}</span>
                    <h2>{{ activeExtraSite.Title }}</h2>
                    <p>{{ activeExtraSite.Description }}</p>
                  </div>
                </div>
              </template>

              <template v-if="activeExtraSite.Mode === 'zip'">
                <label
                  >为 {{ activeExtraSite.Domain }} 上传单个 HTML 文件（.html /
                  .htm）或含 index.html 的 ZIP 压缩包<input
                    type="file"
                    accept=".html,.htm,.zip,text/html,application/zip"
                    @change="zip($event, activeExtraSite)"
                  />
                  <span
                    v-if="activeExtraSite.Bundle"
                    class="pill ok"
                    style="margin-top: 8px"
                    >已暂存 {{ activeExtraSite.Bundle.slice(0, 8) }}</span
                  >
                </label>
                <p class="hint">
                  与主域名静态站点相互隔离，上传后点击右上角「保存并应用」生效。
                </p>
              </template>

              <template v-if="activeExtraSite.Mode === 'reverse'">
                <label
                  >目标反代地址<input
                    class="mono"
                    v-model.trim="activeExtraSite.Upstream"
                    placeholder="http://127.0.0.1:8081 或 https://example.org"
                /></label>
                <p class="hint">
                  仅对访问 {{ activeExtraSite.Domain }} 的浏览器请求生效，不影响主域名展示页面。
                </p>
              </template>
            </template>
          </section>
        </template>

        <!-- ==================== Page 3: Certificates ==================== -->
        <template v-if="page === 3">
          <section>
            <div class="card-head">
              <h3>
                <ShieldCheck aria-hidden="true" />证书来源 ·
                {{
                  allDomains.length > 1
                    ? `${allDomains[0]} + ${allDomains.length - 1} 个附加域名`
                    : c.Domain || "请先配置域名"
                }}
              </h3>
              <span class="pill" :class="certBadgeClass">
                {{ state.expiry || "未知到期日" }}
              </span>
            </div>
            <div v-if="allDomains.length > 1" class="domain-chips compact-chips">
              <span v-for="dom in allDomains" :key="dom" class="pill muted mono">{{
                dom
              }}</span>
            </div>
            <p class="hint" :class="{ bad: !Number.isNaN(days) && days <= 30 }">
              当前证书最早到期日期 {{ state.expiry || "未知" }}
              {{ !Number.isNaN(days) && days <= 30 ? "· 请及时续期" : "" }}
            </p>
            <div class="pair">
              <label
                >托管方式<select v-model="c.Cert">
                  <option value="auto">
                    Let’s Encrypt 自动管理（443，支持跨根域名）
                  </option>
                  <option value="file">本地路径 / 上传 / DNS 签发</option>
                </select></label
              >
              <label
                >TLS 握手协议版本<select v-model="c.TLSMin">
                  <option value="tls1.2">
                    TLS 1.2 + TLS 1.3（默认兼容，优先协商 TLS 1.3）
                  </option>
                  <option value="tls1.3">
                    仅 TLS 1.3（强制使用 TLS 1.3 握手，拒绝 TLS 1.2 及以下）
                  </option>
                </select></label
              >
            </div>
            <p class="hint">
              X.509 证书本身不区分 TLS 1.2 / 1.3，切换握手协议版本无需重新签发或更换证书，点击右上角「保存并应用」即可生效。
            </p>
            <template v-if="c.Cert === 'file'">
              <p v-if="allDomains.length > 1" class="hint">
                当前配置了 {{ allDomains.length }} 个域名：上传或本地证书须包含全部域名（多域名 SAN 或通配符证书），或使用下方 DNS 自动签发一次性申请。
              </p>
              <div class="pair">
                <label
                  >完整证书链路径<input
                    class="mono"
                    v-model.trim="c.Chain"
                    placeholder="/etc/navie/certs/fullchain.pem"
                /></label>
                <label
                  >私钥路径<input
                    class="mono"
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
              acme.sh。签发在后台执行，完成后点击「保存并应用」。
              <template v-if="allDomains.length > 1">
                本次将同时为全部 {{ allDomains.length }} 个域名签发同一张 SAN 证书（需归属同一 DNS 服务商）。
              </template>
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
                >{{ k === "CF_Token" ? "CF_Token（API 令牌）" : k
                }}<input
                  type="password"
                  autocomplete="off"
                  v-model="keys[k]"
                  :placeholder="
                    k === 'CF_Token' ? '填写 Cloudflare API Token' : ''
                  "
              /></label>
            </div>
            <template v-if="provider === 'cf'">
              <p class="hint">
                Cloudflare 只需填写 <code>CF_Token</code>（推荐区域权限：<code>Zone:DNS:Edit</code> + <code>Zone:Zone:Read</code>），无需填写 Account ID。
              </p>
              <details class="adv-details">
                <summary>高级可选参数（CF_Zone_ID / CF_Account_ID，一般留空）</summary>
                <div class="pair">
                  <label
                    >CF_Zone_ID（可选 · 无 Zone:Read 权限的单一根域名 Token 时填写）<input
                      type="password"
                      autocomplete="off"
                      v-model="keys.CF_Zone_ID"
                      placeholder="一般留空"
                  /></label>
                  <label
                    >CF_Account_ID（可选 · 仅多账号同名域名消歧时填写）<input
                      type="password"
                      autocomplete="off"
                      v-model="keys.CF_Account_ID"
                      placeholder="一般留空"
                  /></label>
                </div>
              </details>
            </template>
            <template v-if="provider === 'other'">
              <label
                >acme.sh 插件名（省略 dns_）<input v-model.trim="extra"
              /></label>
              <label
                >凭据 JSON<textarea
                  class="mono"
                  v-model="keys.JSON"
                  placeholder='{"CF_Token":"..."}'
              /></label>
            </template>
            <label class="toggle-row">
              <input type="checkbox" class="switch" v-model="wild" />
              <span>{{
                allDomains.length > 1
                  ? `同时为全部 ${allDomains.length} 个域名签发通配符证书（*.域名）`
                  : `同时签发 *.${c.Domain}`
              }}</span>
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
            <p class="hint">
              仅记录通过上方「DNS 自动签发」申请证书的每日定时续期检查（<code>退出码 0</code> 代表定时任务执行正常；若 <code>Starting cron</code> 与 <code>End cron</code> 之间无域名输出，说明当前未通过 DNS 签发过证书——443 自动管理模式由核心内置自动续期，无需经过此任务）。
            </p>
            <pre class="log-box">{{
              state.renewal || "暂无定时检查记录"
            }}</pre>
          </section>
        </template>

        <!-- ==================== Page 4: Core Management ==================== -->
        <template v-if="page === 4">
          <section>
            <div class="card-head">
              <h3>
                <Cpu aria-hidden="true" />当前核心 ·
                {{ state.version || "未安装" }}
              </h3>
              <span class="pill" :class="coreStatusClass">{{
                coreStatusText
              }}</span>
            </div>
            <p class="hint">
              {{ state.platform }} ·
              优先下载官方预编译核心，缺少匹配版本时本机编译（需已执行
              <code>sudo navie tools</code>）。安装过程在后台执行。
            </p>
            <div class="row" style="margin-bottom: 12px">
              <button type="button" @click="fetchReleases">
                <RefreshCw aria-hidden="true" />获取上游版本
              </button>
            </div>
            <label
              >目标版本<input
                class="mono"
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
                <span>安装指定版本</span>
                <ChevronRight aria-hidden="true" />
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
              仅上传可信的 Linux 可执行文件，校验值应来自独立的可信来源。
            </p>
            <div class="pair">
              <label
                >核心文件<input type="file" @change="bin = file($event)"
              /></label>
              <label>SHA-256<input class="mono" v-model.trim="sha" /></label>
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

        <!-- ==================== Page 5: Panel Settings ==================== -->
        <template v-if="page === 5">
          <!-- First-class Admin Login Username & Password Card at Top -->
          <section>
            <div class="card-head">
              <h3><Lock aria-hidden="true" />管理员登录账号与密码</h3>
              <div class="row">
                <code class="mono">{{ state.adminUser || "admin" }}</code>
                <span v-if="state.defaultAdminUser" class="pill warn">
                  建议修改默认用户名
                </span>
              </div>
            </div>
            <p class="hint">
              支持单独修改登录用户名、单独修改密码或同时修改。保存后会自动注销其他登录会话；忘记时可在服务器运行
              <code>sudo navie user</code> 或 <code>sudo navie reset</code>。
            </p>
            <form
              ref="credForm"
              data-save-scope="credentials"
              @submit.prevent="saveCredentials"
            >
              <div class="pair">
                <label>
                  管理员用户名（3–32 位字母、数字、. _ -）
                  <input
                    type="text"
                    autocomplete="username"
                    autocapitalize="off"
                    spellcheck="false"
                    v-model.trim="adminUserInput"
                    :class="{ 'is-invalid': adminUserInput && !adminUserValid }"
                    required
                  />
                  <span
                    v-if="adminUserInput && !adminUserValid"
                    class="field-msg bad"
                    >用户名须为 3–32 位字母、数字、. _ -</span
                  >
                </label>
                <div class="field-cell">
                  <label for="cred-cur-pwd">当前登录密码（必填验证）</label>
                  <div class="row input-group">
                    <input
                      id="cred-cur-pwd"
                      :type="credPwdShown ? 'text' : 'password'"
                      autocomplete="current-password"
                      v-model="currentPwd"
                      required
                    />
                    <button
                      type="button"
                      class="icon-btn"
                      :title="credPwdShown ? '隐藏密码' : '显示密码'"
                      :aria-label="credPwdShown ? '隐藏密码' : '显示密码'"
                      @click="credPwdShown = !credPwdShown"
                    >
                      <EyeOff v-if="credPwdShown" aria-hidden="true" />
                      <Eye v-else aria-hidden="true" />
                    </button>
                  </div>
                </div>
                <label>
                  新登录密码 · 12–72 字节（留空仅修改用户名）
                  <input
                    :type="credPwdShown ? 'text' : 'password'"
                    autocomplete="new-password"
                    v-model="nextPwd"
                    :class="{ 'is-invalid': nextPwd && !nextPwdValid }"
                    placeholder="不修改密码请留空"
                  />
                  <span
                    v-if="nextPwd"
                    class="field-msg"
                    :class="nextPwdValid ? 'ok-text' : 'bad'"
                  >
                    {{
                      nextPwdValid
                        ? `密码长度符合要求（${nextPwdBytes} 字节）`
                        : `当前 ${nextPwdBytes} 字节，需为 12–72 字节`
                    }}
                  </span>
                </label>
                <label>
                  确认新密码
                  <input
                    :type="credPwdShown ? 'text' : 'password'"
                    autocomplete="new-password"
                    v-model="confirmPwd"
                    :disabled="!nextPwd"
                    :class="{
                      'is-invalid': nextPwd && confirmPwd && !confirmPwdMatch,
                    }"
                    placeholder="再次输入新密码"
                  />
                  <span
                    v-if="nextPwd && confirmPwd && !confirmPwdMatch"
                    class="field-msg bad"
                    >两次输入的新密码不一致</span
                  >
                </label>
              </div>
              <div class="row" style="margin-top: 6px">
                <button
                  type="submit"
                  class="primary"
                  :disabled="!canSubmitCredentials"
                >
                  <Check aria-hidden="true" />保存登录凭据
                </button>
                <button
                  v-if="credDirty"
                  type="button"
                  @click="resetCredentialsDraft"
                >
                  还原编辑
                </button>
              </div>
            </form>
          </section>

          <section data-save-scope="panel-path">
            <div class="card-head">
              <h3><Settings aria-hidden="true" />自定义面板访问路径</h3>
              <code class="mono">{{ state.panelPath || "/" }}</code>
            </div>
            <p class="hint">
              设置后访问非该前缀路径将返回 404，可减少暴露面。若遗忘路径，可在终端运行
              <code>sudo n-ui</code> 选 7 重置为 <code>/</code>。
            </p>
            <div class="pair align-end">
              <label
                >路径前缀（如 /panel-abc/，留空或 / 恢复根路径）<input
                  class="mono"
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
              <h3><ShieldAlert aria-hidden="true" />两步验证（2FA / TOTP）</h3>
              <span
                class="pill"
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
              <div v-else class="inset-panel">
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
                      fill="#111827"
                    />
                  </svg>
                  <div class="share-info">
                    <div class="field-cell" style="margin: 0 0 10px">
                      <label for="totp-secret-box">手动输入密钥（Base32）</label>
                      <div class="row input-group">
                        <input
                          id="totp-secret-box"
                          type="text"
                          class="mono"
                          :value="totpSetup.secret"
                          readonly
                        />
                        <button
                          type="button"
                          @click="copyText(totpSetup!.secret, '已复制 2FA 密钥')"
                        >
                          <Copy aria-hidden="true" />复制
                        </button>
                      </div>
                    </div>
                    <label
                      >输入验证器显示的 6 位验证码<input
                        type="text"
                        class="mono"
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
                  >当前管理员密码<input
                    type="password"
                    v-model="totpDisablePwd"
                /></label>
                <label
                  >当前 6 位动态验证码<input
                    type="text"
                    class="mono"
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
              SHA-256 校验；不包含管理员用户名、口令哈希与 2FA 密钥，恢复不会锁死登录。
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
              <span class="audit-meta mono">{{ item.time }} · {{ item.ip }}</span>
            </div>
          </section>
        </template>
      </fieldset>

      <footer class="main-foot">
        <span class="mono"
          >n-ui {{ state.panelVersion }} · {{ state.platform }}</span
        >
      </footer>
    </main>
  </div>
</template>
