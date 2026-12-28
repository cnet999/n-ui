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

const tabs = ["概览", "代理与账号", "网站部署", "证书管理", "核心管理", "面板设置"];
const icons = [LayoutDashboard, Users, Globe2, ShieldCheck, Cpu, Settings];
const plainRemote =
  location.protocol === "http:" &&
  !["127.0.0.1", "localhost", "[::1]"].includes(location.hostname);

const page = ref(0),
  password = ref(""),
  totpCode = ref(""),
  needTotp = ref(false),
  state = ref<any>(),
  c = ref<any>({}),
  busy = ref(""),
  notice = ref(""),
  failed = ref(false),
  task = ref<TaskStatus | null>(null);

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
      JSON.stringify(c.value) !== JSON.stringify(state.value.config)),
);
const active = (a: User) =>
  a.Enabled && (!a.Expires || Date.parse(a.Expires) > Date.now());
const days = computed(() => {
  if (!state.value?.expiry) return NaN;
  return Math.floor((Date.parse(state.value.expiry) - Date.now()) / 86400000);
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
  c.value = structuredClone(JSON.parse(JSON.stringify(src)));
  if (!Array.isArray(c.value.Accounts)) c.value.Accounts = [];
  if (page.value === 5) {
    await loadAudit();
  }
}

function discardDraft() {
  if (!confirm("确认放弃待应用草稿并恢复显示当前线上配置？")) return;
  job(
    "放弃草稿",
    async () => {
      await api("draft/discard");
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
    await load();
  } catch {}
});
onUnmounted(stopPoll);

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
    dirty.value &&
    !state.value?.draft &&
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
      return (res.draft ? "已保存为草稿（线上未变更）：" : "已恢复配置：") + res.notes.join("；");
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
        Revision: state.value.revision,
      });
      exportBox.value = null;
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
  <div v-if="!state" class="entry">
    <form @submit.prevent="login" class="card">
      <div class="brand"><i>N</i> navie</div>
      <h1>登录管理面板</h1>
      <p v-if="plainRemote" class="bad" role="alert">
        当前连接使用明文 HTTP。仅在受信任的隔离网络中登录，公网请改用 HTTPS。
      </p>
      <p v-else>使用本机安装时设置的管理员口令。</p>
      <label
        >管理员口令<input
          type="password"
          autocomplete="current-password"
          v-model="password"
          autofocus
          required
      /></label>
      <label v-if="needTotp"
        >两步验证码（6 位数字）<input
          type="text"
          inputmode="numeric"
          autocomplete="one-time-code"
          maxlength="6"
          v-model="totpCode"
          placeholder="000000"
          required
      /></label>
      <button class="primary" :disabled="!!busy">
        {{ busy || "登录" }}<ArrowRight />
      </button>
      <p :class="{ bad: failed }">{{ notice }}</p>
    </form>
  </div>
  <div class="shell" v-else>
    <aside>
      <div class="brand"><i>N</i> navie</div>
      <small>服务管理</small>
      <nav>
        <button
          v-for="(t, i) in tabs"
          :key="t"
          :class="{ chosen: page === i }"
          @click="page = i"
        >
          <component :is="icons[i]" />{{ t }}
        </button>
      </nav>
      <footer>
        <small>{{ state.platform }}</small
        ><button @click="logout"><LogOut />退出登录</button>
      </footer>
    </aside>
    <main>
      <header>
        <div>
          <small>NAVIE / {{ state.accessMode }}</small>
          <h1>{{ tabs[page] }}</h1>
        </div>
        <div class="row">
          <button @click="refresh" title="刷新"><RefreshCw /></button
          ><button
            class="primary"
            :disabled="!!busy || (!dirty && state.running)"
            @click="apply"
          >
            <Check />{{ dirty ? "保存并应用" : "应用配置" }}
          </button>
        </div>
      </header>
      <div v-if="state.draft" class="note pending" role="status">
        <div class="line">
          <div>
            <strong>存在待补全的恢复草稿（当前线上配置未变更）</strong>
            <div v-for="(n, idx) in state.draftNotes || []" :key="idx">
              · {{ n }}
            </div>
          </div>
          <button type="button" @click="discardDraft">放弃草稿</button>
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
          <section class="hero">
            <svg viewBox="0 0 500 230" preserveAspectRatio="none">
              <path
                v-for="n in 27"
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
              /></svg
            ><small>PROXY GATEWAY</small>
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
            <button @click="page = state.version ? 1 : 4">
              {{ state.version ? "配置代理" : "安装核心" }}<ArrowRight />
            </button>
          </section>
          <div class="grid">
            <div
              class="card"
              v-for="(item, i) in [
                ['面板运行时间', state.uptime],
                ['有效账号', state.config.Accounts.filter(active).length],
                ['证书到期', state.expiry || '未检测到'],
              ]"
              :key="String(item[0])"
            >
              <component :is="[Activity, Users, ShieldCheck][i]" />
              <p>{{ item[0] }}</p>
              <strong
                :class="{ bad: i === 2 && !Number.isNaN(days) && days <= 30 }"
                >{{ item[1] }}</strong
              >
            </div>
          </div>
          <section>
            <h3>服务信息</h3>
            <div class="line">
              <span>面板版本</span>{{ state.panelVersion }}
            </div>
            <div class="line">
              <span>核心版本</span>{{ state.version || "未安装" }}
            </div>
            <div class="line">
              <span>面板路径</span><code>{{ state.panelPath || "/" }}</code>
            </div>
            <div class="line">
              <span>两步验证</span>{{ state.totpEnabled ? "已开启" : "未开启" }}
            </div>
            <div class="line">
              <span>TCP 端口</span>
              <div class="row">
                <b v-for="(ok, p) in state.ports" :key="'tcp-' + p"
                  >{{ p }} {{ ok ? "可用" : "已占用" }}</b
                >
              </div>
            </div>
            <div class="line">
              <span>UDP 端口 (QUIC)</span>
              <div class="row">
                <b v-for="(ok, p) in state.udpPorts" :key="'udp-' + p"
                  >{{ p }} {{ ok ? "可用" : "已占用" }}</b
                >
              </div>
            </div>
            <div class="line">
              <span>最近操作</span>{{ state.last || "暂无操作" }}
            </div>
          </section>
        </template>
        <template v-if="page === 1">
          <section>
            <h3><Server />代理入口</h3>
            <div class="pair">
              <label
                >服务域名<input
                  v-model.trim="c.Domain"
                  placeholder="site.example.com" /></label
              ><label
                >HTTPS 端口<input
                  type="number"
                  min="1"
                  max="65535"
                  v-model.number="c.Port"
              /></label>
            </div>
            <label class="row"
              ><input type="checkbox" v-model="c.QUIC" />启用 HTTP/3 (QUIC)
              协议（需放行同端口 UDP，关闭后仅使用 HTTP/1.1 + HTTP/2）</label
            >
            <p>
              保留原站可选 8443 和 DNS 验证。接管 443
              前，请先把原站迁至内部端口，再配置网站反向代理。
            </p>
          </section>
          <section>
            <div class="line">
              <h3>代理账号</h3>
              <button @click="add"><Plus />添加账号</button>
            </div>
            <p>
              未设置有效账号时仅提供网站。到期或停用后拒绝新连接，已有连接自然结束（如需立即断开所有连接，可在核心管理重启核心）。时间使用本地时区。
            </p>
            <div
              v-for="(a, i) in c.Accounts as User[]"
              :key="rowKey(a)"
              class="user"
            >
              <div class="pair">
                <label>用户名<input v-model.trim="a.Name" /></label
                ><label
                  >备注（可选）<input
                    v-model.trim="a.Remark"
                    placeholder="如：手机 / 家用" /></label
                ><label
                  >密码 · 至少 12 位
                  <div class="row">
                    <input
                      :type="shown[rowKey(a)] ? 'text' : 'password'"
                      v-model="a.Password"
                      autocomplete="new-password"
                      placeholder="留空保留原密码"
                    /><button
                      type="button"
                      :title="shown[rowKey(a)] ? '隐藏密码' : '显示密码'"
                      @click="shown[rowKey(a)] = !shown[rowKey(a)]"
                    >
                      <EyeOff v-if="shown[rowKey(a)]" /><Eye v-else /></button
                    ><button
                      type="button"
                      title="复制密码"
                      :disabled="!a.Password"
                      @click="copyText(a.Password, '已复制账号密码')"
                    >
                      <Copy /></button
                    ><button
                      type="button"
                      title="随机密码"
                      @click="
                        a.Password = random();
                        shown[rowKey(a)] = true;
                      "
                    >
                      <Shuffle />
                    </button></div
                ></label>
                <label
                  >到期时间<input
                    type="datetime-local"
                    :value="local(a.Expires)"
                    @change="a.Expires = time($event)"
                /></label>
              </div>
              <div class="row">
                <label class="row"
                  ><input type="checkbox" v-model="a.Enabled" />{{
                    active(a) ? "有效" : a.Enabled ? "已到期" : "禁用"
                  }}</label
                ><button
                  :disabled="dirty || !active(a)"
                  @click="openExport(a, 'https')"
                >
                  <QrCode />分享 / 导出</button
                ><button title="删除" @click="c.Accounts.splice(i, 1)">
                  <Trash2 />
                </button>
              </div>
              <div
                v-if="exportBox && exportBox.accountName === a.Name"
                class="share-box"
              >
                <div class="line">
                  <div class="row">
                    <button
                      :class="{ primary: exportBox.proto === 'https' }"
                      @click="openExport(a, 'https')"
                    >
                      HTTPS (H2)
                    </button>
                    <button
                      :class="{ primary: exportBox.proto === 'quic' }"
                      :disabled="!state.config.QUIC"
                      @click="openExport(a, 'quic')"
                    >
                      QUIC (H3)
                    </button>
                  </div>
                  <button title="关闭" @click="exportBox = null"><X /></button>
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
                      fill="#102e30"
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
                        class="primary"
                        @click="copyText(exportBox.uri, '已复制分享链接')"
                      >
                        <Copy />复制链接
                      </button>
                      <button @click="downloadExportJSON">
                        <Download />下载 JSON
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </section>
        </template>
        <template v-if="page === 2"
          ><section>
            <h3>发布方式</h3>
            <div class="row">
              <button
                v-for="(v, k) in {
                  template: '内置模板',
                  zip: '静态网站',
                  reverse: '反向代理',
                }"
                :key="k"
                :class="{ primary: c.Mode === k }"
                @click="c.Mode = k"
              >
                {{ v }}
              </button>
            </div>
            <template v-if="c.Mode === 'template'"
              ><label
                >模板<select v-model="c.Site">
                  <option value="studio">林间 · 工作室</option>
                  <option value="journal">夜读 · 日志</option>
                </select></label
              ><label>网站标题<input v-model="c.Title" /></label
              ><label>正文<textarea v-model="c.Description" rows="4" /></label>
              <div class="preview" :class="c.Site">
                <small>{{
                  c.Site === "studio" ? "FIELD STUDIO" : "DAILY JOURNAL"
                }}</small>
                <h2>{{ c.Title }}</h2>
                {{ c.Description }}
              </div></template
            >
            <template v-if="c.Mode === 'zip'">
              <label
                >上传单个 HTML 文件（.html / .htm）或根目录含 index.html 的 ZIP
                压缩包<input
                  type="file"
                  accept=".html,.htm,.zip,text/html,application/zip"
                  @change="zip"
                />{{ c.Bundle ? "已选择 " + c.Bundle.slice(0, 8) : "" }}</label
              >
              <p>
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
              <p>
                支持反代本机服务（如 http://127.0.0.1:8080）或外部 HTTPS
                网站作为伪装站（如 https://example.org，将自动改写上游 Host
                头）。
              </p>
            </template></section
        ></template>
        <template v-if="page === 3"
          ><section>
            <h3>证书来源 · {{ c.Domain || "请先配置域名" }}</h3>
            <p :class="{ bad: !Number.isNaN(days) && days <= 30 }">
              当前证书到期日期 {{ state.expiry || "未知" }}
              {{ !Number.isNaN(days) && days <= 30 ? "· 请及时续期" : "" }}
            </p>
            <select v-model="c.Cert">
              <option value="auto">Let’s Encrypt 自动管理（443）</option>
              <option value="file">本地路径 / 上传 / DNS 签发</option>
            </select>
            <template v-if="c.Cert === 'file'"
              ><label
                >完整证书链路径<input
                  v-model.trim="c.Chain"
                  placeholder="/etc/navie/certs/fullchain.pem" /></label
              ><label
                >私钥路径<input
                  v-model.trim="c.Key"
                  placeholder="/etc/navie/certs/key.pem"
              /></label>
              <div class="pair">
                <label
                  >证书 PEM / CRT<input
                    ref="certInput"
                    type="file"
                    @change="cert = file($event)" /></label
                ><label
                  >私钥 PEM / KEY<input
                    ref="keyInput"
                    type="file"
                    @change="key = file($event)"
                /></label>
              </div>
              <button :disabled="!key || !cert" @click="requestCert(false)">
                上传并验证
              </button></template
            >
          </section>
          <section>
            <h3>DNS 自动签发与续期</h3>
            <p>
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
              ><label>联系邮箱<input type="email" v-model.trim="mail" /></label>
              <label v-for="k in providers[provider].slice(1)" :key="k"
                >{{ k
                }}<input type="password" autocomplete="off" v-model="keys[k]"
              /></label>
            </div>
            <template v-if="provider === 'other'"
              ><label
                >acme.sh 插件名（省略 dns_）<input v-model.trim="extra" /></label
              ><label
                >凭据 JSON<textarea
                  v-model="keys.JSON"
                  placeholder='{"CF_Token":"..."}'
              /></label>
            </template>
            <label class="row"
              ><input type="checkbox" v-model="wild" />同时签发 *.{{
                c.Domain
              }}</label
            ><button
              :disabled="!c.Domain || !!task?.running"
              @click="requestCert(true)"
            >
              <KeyRound />申请证书
            </button>
          </section>
          <section>
            <h3>DNS 续期日志</h3>
            <pre style="white-space: pre-wrap">{{
              state.renewal || "暂无定时检查记录"
            }}</pre>
          </section></template
        >
        <template v-if="page === 4"
          ><section>
            <h3>当前核心 · {{ state.version || "未安装" }}</h3>
            <p>
              {{ state.platform }} ·
              优先使用官方核心，缺少匹配版本时本机编译（需已执行
              <code>sudo navie tools</code>）。安装将在后台执行。
            </p>
            <button @click="fetchReleases">
              <RefreshCw />获取上游版本
            </button>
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
                class="primary"
                :disabled="!tag || !!task?.running"
                @click="install(false)"
              >
                安装指定版本<ChevronRight /></button
              ><button
                v-if="!state.running"
                :disabled="!state.version || !!task?.running"
                @click="coreAction('start', '启动')"
              >
                <Play />启动核心</button
              ><button
                v-else
                :disabled="!state.version || !!task?.running"
                @click="coreAction('stop', '停止')"
              >
                <Square />停止核心</button
              ><button
                :disabled="!state.version || !!task?.running"
                @click="coreAction('restart', '重启')"
              >
                重启核心
              </button>
            </div>
          </section>
          <section>
            <h3>自定义核心</h3>
            <p>仅上传可信的 Linux 可执行文件。校验值应来自独立的可信来源。</p>
            <label
              >核心文件<input type="file" @change="bin = file($event)" /></label
            ><label>SHA-256<input v-model.trim="sha" /></label
            ><button
              :disabled="!bin || sha.length !== 64 || !!task?.running"
              @click="install(true)"
            >
              上传并安装
            </button>
          </section></template
        >
        <template v-if="page === 5">
          <section>
            <h3><Settings />自定义面板访问路径</h3>
            <p>
              设置后访问非该前缀路径将返回 404，可防止路径扫描。若遗忘路径，可在终端运行
              <code>sudo n-ui</code> 选 7 重置为 <code>/</code>。
            </p>
            <div class="pair">
              <label
                >路径前缀（如 /panel-abc/，留空或 / 恢复根路径）<input
                  v-model.trim="panelPathInput"
                  placeholder="/panel-abc/"
              /></label>
              <div>
                <button class="primary" @click="savePanelPath">
                  保存面板路径
                </button>
              </div>
            </div>
          </section>
          <section>
            <h3><Lock />修改管理员口令</h3>
            <form @submit.prevent="updatePassword">
              <div class="pair">
                <label
                  >当前口令<input
                    type="password"
                    autocomplete="current-password"
                    v-model="currentPwd"
                    required /></label
                ><label
                  >新口令 · 12–72 位<input
                    type="password"
                    autocomplete="new-password"
                    v-model="nextPwd"
                    required /></label
                ><label
                  >确认新口令<input
                    type="password"
                    autocomplete="new-password"
                    v-model="confirmPwd"
                    required /></label
                ><div>
                  <button
                    type="submit"
                    :disabled="!currentPwd || !nextPwd || !confirmPwd"
                  >
                    更新口令
                  </button>
                </div>
              </div>
            </form>
          </section>
          <section>
            <h3><ShieldAlert />两步验证（2FA / TOTP）</h3>
            <p>
              当前状态：<strong>{{
                state.totpEnabled ? "已开启" : "未开启"
              }}</strong
              >。支持 Google Authenticator / 2FAS / 1Password
              等标准验证器。如丢失设备可在终端运行
              <code>sudo n-ui</code> 选 6 紧急关闭。
            </p>
            <template v-if="!state.totpEnabled">
              <button v-if="!totpSetup" @click="startTOTPSetup">
                <QrCode />生成绑定二维码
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
                      fill="#102e30"
                    />
                  </svg>
                  <div class="share-info">
                    <label
                      >手动输入密钥（Base32）
                      <div class="row">
                        <input type="text" :value="totpSetup.secret" readonly />
                        <button
                          type="button"
                          @click="copyText(totpSetup!.secret, '已复制 2FA 密钥')"
                        >
                          <Copy />复制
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
                        class="primary"
                        :disabled="totpEnableCode.trim().length !== 6"
                        @click="confirmEnableTOTP"
                      >
                        确认启用 2FA
                      </button>
                      <button @click="totpSetup = null">取消</button>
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
                    v-model="totpDisablePwd" /></label
                ><label
                  >当前 6 位动态验证码<input
                    type="text"
                    inputmode="numeric"
                    maxlength="6"
                    v-model="totpDisableCode"
                    placeholder="000000"
                /></label>
              </div>
              <button
                :disabled="!totpDisablePwd || totpDisableCode.trim().length !== 6"
                @click="disableTOTP"
              >
                关闭两步验证
              </button>
            </template>
          </section>
          <section>
            <h3><Download />配置备份与恢复</h3>
            <p>
              备份包含代理入口、全部账号及密码、网站设置和面板路径，并附带
              SHA-256 校验；不包含管理员口令哈希与 2FA 密钥，恢复不会锁死登录。
            </p>
            <div class="row">
              <button class="primary" @click="downloadBackup">
                <Download />下载配置备份
              </button>
            </div>
            <label
              >选择备份 JSON 文件<input
                ref="backupInput"
                type="file"
                accept=".json"
                @change="backupFile = file($event)"
            /></label>
            <button :disabled="!backupFile" @click="restoreFromBackup">
              <Upload />恢复配置
            </button>
          </section>
          <section>
            <div class="line">
              <h3><History />登录与安全审计日志</h3>
              <button @click="loadAudit"><RefreshCw />刷新日志</button>
            </div>
            <p v-if="!audits.length">暂无审计记录。</p>
            <div
              v-for="(item, idx) in audits"
              :key="item.time + '-' + idx"
              class="line audit-row"
            >
              <div>
                <b :class="item.ok ? 'ok-tag' : 'bad-tag'">{{
                  item.ok ? "成功" : "失败"
                }}</b>
                <span> {{ item.action }} · {{ item.detail }}</span>
              </div>
              <small>{{ item.time }} · {{ item.ip }}</small>
            </div>
          </section>
        </template>
      </fieldset>
    </main>
  </div>
</template>
