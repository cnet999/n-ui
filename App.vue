<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from "vue";
import {
  LayoutDashboard,
  Globe2,
  Users,
  ShieldCheck,
  Cpu,
  LogOut,
  RefreshCw,
  ArrowRight,
  Plus,
  Trash2,
  Download,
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
} from "lucide-vue-next";

type User = {
  ID?: string;
  Name: string;
  Password: string;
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

const tabs = ["概览", "代理与账号", "网站部署", "证书管理", "核心管理"];
const icons = [LayoutDashboard, Users, Globe2, ShieldCheck, Cpu];
const plainRemote =
  location.protocol === "http:" &&
  !["127.0.0.1", "localhost", "[::1]"].includes(location.hostname);

const page = ref(0),
  password = ref(""),
  state = ref<any>(),
  c = ref<any>({}),
  busy = ref(""),
  notice = ref(""),
  failed = ref(false),
  task = ref<TaskStatus | null>(null);

const currentPwd = ref(""),
  nextPwd = ref(""),
  confirmPwd = ref("");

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
    JSON.stringify(c.value) !== JSON.stringify(state.value.config),
);
const active = (a: User) =>
  a.Enabled && (!a.Expires || Date.parse(a.Expires) > Date.now());
const days = computed(() => {
  if (!state.value?.expiry) return NaN;
  return Math.floor((Date.parse(state.value.expiry) - Date.now()) / 86400000);
});
const file = (e: Event) => (e.target as HTMLInputElement).files?.[0];

async function api(op: string, body: any = {}) {
  const r = await fetch("/api/" + op, {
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

async function load() {
  state.value = await api("state");
  c.value = structuredClone(JSON.parse(JSON.stringify(state.value.config)));
  if (!Array.isArray(c.value.Accounts)) c.value.Accounts = [];
  task.value = state.value.task || null;
  if (task.value?.running) {
    schedulePoll(task.value.id);
  }
}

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
    await api("login", { Password: password.value });
    password.value = "";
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
    },
    "管理员口令已更新，其他登录会话已注销",
  );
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

function exportUser(a: User) {
  job(
    "导出",
    async () => {
      const data = await api("export?name=" + encodeURIComponent(a.Name));
      const link = document.createElement("a");
      link.href = URL.createObjectURL(
        new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
      );
      link.download = a.Name + ".json";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    },
    "配置包含账号口令，请妥善保管",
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
  return s ? new Date(s).toISOString() : "";
}

function zip(e: Event) {
  const f = file(e);
  if (f)
    job(
      "解压",
      async () => {
        c.value.Bundle = await api("bundle", f);
      },
      "网站已暂存，请保存并应用",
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
          required /></label
      ><button class="primary" :disabled="!!busy">
        {{ busy || "登录" }}<ArrowRight />
      </button>
      <p class="bad">{{ notice }}</p>
    </form>
  </div>
  <div class="shell" v-else>
    <aside>
      <div class="brand"><i>N</i> navie</div>
      <small>本机管理</small>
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
      <div
        v-if="task?.running"
        class="note pending"
        role="status"
      >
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
            ><small>NAÏVEPROXY</small>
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
                state.config.Domain || "安装核心后，设置域名、代理账号和网站。"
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
              <strong :class="{ bad: i === 2 && !Number.isNaN(days) && days <= 30 }">{{
                item[1]
              }}</strong>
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
              <span>TCP 端口</span>
              <div class="row">
                <b v-for="(ok, p) in state.ports" :key="String(p)"
                  >{{ p }} {{ ok ? "可用" : "已占用" }}</b
                >
              </div>
            </div>
            <div class="line">
              <span>最近操作</span>{{ state.last || "暂无操作" }}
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
              未设置有效账号时仅提供网站。到期或停用后约 10 秒内断开旧连接。时间使用本地时区。
            </p>
            <div
              v-for="(a, i) in c.Accounts as User[]"
              :key="rowKey(a)"
              class="user"
            >
              <div class="pair">
                <label>用户名<input v-model.trim="a.Name" /></label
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
                <div class="row">
                  <label class="row"
                    ><input type="checkbox" v-model="a.Enabled" />{{
                      active(a) ? "有效" : a.Enabled ? "已到期" : "禁用"
                    }}</label
                  ><button
                    :disabled="dirty || !active(a)"
                    @click="exportUser(a)"
                  >
                    <Download />导出</button
                  ><button title="删除" @click="c.Accounts.splice(i, 1)">
                    <Trash2 />
                  </button>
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
            <label v-if="c.Mode === 'zip'"
              >ZIP 根目录需含 index.html<input
                type="file"
                accept=".zip"
                @change="zip"
              />{{ c.Bundle ? "已选择 " + c.Bundle.slice(0, 8) : "" }}</label
            >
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
      </fieldset>
    </main>
  </div>
</template>
