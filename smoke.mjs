import { chromium } from 'playwright-core'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, rmSync } from 'node:fs'
import { resolve } from 'node:path'
import { randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'

const dir = mkdtempSync(resolve(tmpdir(), 'navie-test-'))
const bin = resolve(process.argv[2] || 'navie.exe')
const initUser = 'adm_init01'
const nextUser = 'ops_admin9'
// Include leading and trailing spaces to verify end-to-end whitespace parity across CLI and Web UI.
const pwd = ' ' + randomBytes(12).toString('hex') + ' '
const nextPwd = ' ' + randomBytes(12).toString('hex') + ' '
const env = { ...process.env, NAVIE_HOME: dir, NAVIE_ADDR: '127.0.0.1:17891' }
execFileSync(bin, ['reset', '-u', initUser], { env, input: pwd + '\n' })
assert.equal(execFileSync(bin, ['user'], { env }).toString().trim(), initUser)
// Verify CLI semver comparison used by `navie update` across all 4 required pairs.
assert.equal(execFileSync(bin, ['compare-version', 'v1.6.0', 'v1.5.0']).toString().trim(), 'newer')
assert.equal(execFileSync(bin, ['compare-version', 'v1.6.0', 'v1.6.0']).toString().trim(), 'same')
assert.equal(execFileSync(bin, ['compare-version', 'v1.6.0', 'v1.7.0']).toString().trim(), 'upgrade')
assert.equal(execFileSync(bin, ['compare-version', 'v1.9.0', 'v1.10.0']).toString().trim(), 'upgrade')
assert.equal(execFileSync(bin, ['compare-version', 'v1.10.0', 'v1.11.0']).toString().trim(), 'upgrade')
assert.equal(execFileSync(bin, ['compare-version', 'v1.11.0', 'v1.12.0']).toString().trim(), 'upgrade')
assert.equal(execFileSync(bin, ['compare-version', 'v1.12.0', 'v1.13.0']).toString().trim(), 'upgrade')
assert.equal(execFileSync(bin, ['compare-version', 'v1.13.0', 'v1.14.0']).toString().trim(), 'upgrade')
assert.equal(execFileSync(bin, ['compare-version', 'v1.14.0', 'v1.15.0']).toString().trim(), 'upgrade')
// Verify `panel sync-core` fails closed when Caddyfile exists without panel.db (and never creates an empty DB).
const orphanDir = mkdtempSync(resolve(tmpdir(), 'navie-sync-orphan-'))
try {
  mkdirSync(resolve(orphanDir, 'core'), { recursive: true })
  writeFileSync(resolve(orphanDir, 'core', 'Caddyfile'), ':443 {}')
  let syncFailed = false
  try {
    execFileSync(bin, ['sync-core'], { env: { ...process.env, NAVIE_HOME: orphanDir }, stdio: 'pipe' })
  } catch {
    syncFailed = true
  }
  assert.equal(syncFailed, true, 'sync-core must fail closed when panel.db is missing')
  assert.equal(existsSync(resolve(orphanDir, 'panel.db')), false, 'sync-core must not create an empty panel.db')
} finally {
  rmSync(orphanDir, { recursive: true, force: true })
}
const proc = spawn(bin, [], { env, windowsHide: true })
let browser
try {
  await new Promise((ok, no) => { proc.stderr.once('data', ok); proc.once('exit', no) })
  browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'chrome', headless: true })
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } })
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  let applyRequests = 0
  page.on('request', req => {
    if (req.url().includes('/api/apply')) applyRequests++
  })
  page.setDefaultTimeout(5000)

  await page.goto('http://127.0.0.1:17891/')
  await page.getByText('终端可通过 sudo naive user 查看账号').waitFor()
  // Verify dark/light mode toggle before login.
  await page.getByRole('button', { name: '深色模式', exact: true }).click()
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-darkmode')), 'true')
  await page.getByRole('button', { name: '浅色模式', exact: true }).click()
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-darkmode')), 'false')

  const click = name => page.getByRole('button', { name, exact: true }).click()

  // Wrong username and trimmed password must both be rejected with the exact same generic error.
  await page.getByLabel('管理员用户名').fill('wrong_user')
  await page.getByLabel('管理员密码').fill(pwd)
  await click('登录')
  await page.getByText('用户名或口令错误').waitFor()
  assert.equal(await page.getByLabel('管理员用户名').inputValue(), 'wrong_user')

  await page.getByLabel('管理员用户名').fill(initUser)
  await page.getByLabel('管理员密码').fill(pwd.trim())
  await click('登录')
  await page.getByText('用户名或口令错误').waitFor()

  // Exact spaced password set via CLI logs in cleanly.
  await page.getByLabel('管理员密码').fill(pwd)
  await click('登录')
  await page.locator('.hero').waitFor()
  await page.locator('.line', { hasText: '面板版本' }).getByText('1.15.0').waitFor()
  await page.locator('aside .brand-ver').getByText('v1.15.0').waitFor()
  // Verify 3x-ui style System Status panel & 4 circular gauges on Overview.
  await page.locator('.sys-panel').waitFor()
  assert.equal(await page.locator('.sys-panel .gauge-card').count(), 4)
  await page.locator('.sys-panel').getByText('系统负载 (1 / 5 / 15m)').waitFor()
  await page.locator('.sys-panel').getByText('实时网络速率').waitFor()
  await page.locator('.line', { hasText: 'TLS 握手协议' }).getByText('TLS 1.2 + TLS 1.3').waitFor()
  await page.locator('.line', { hasText: '管理员账号' }).getByText(initUser).waitFor()
  await page.locator('.line', { hasText: 'UDP 端口 (QUIC)' }).waitFor()

  // Verify desktop sidebar collapse & expand toggle.
  await page.getByRole('button', { name: '折叠侧边栏', exact: true }).click()
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-sidebar')), 'collapsed')
  await page.getByRole('button', { name: '展开侧边栏', exact: true }).click()
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-sidebar')), null)

  // Verify the arrow icon inside the hero button is sized like an icon and does not overlap text.
  const heroBtn = page.locator('.hero button.primary')
  const heroSvg = page.locator('.hero button.primary svg')
  const btnBox = await heroBtn.boundingBox()
  const svgBox = await heroSvg.boundingBox()
  assert(btnBox && svgBox, 'missing hero button or arrow icon box')
  assert(svgBox.width <= 24 && svgBox.height <= 24, `hero arrow icon stretched: ${svgBox.width}x${svgBox.height}`)
  assert(svgBox.x >= btnBox.x + 40, `hero arrow overlaps button text: svg.x=${svgBox.x} btn.x=${btnBox.x}`)

  // Prepare unsaved proxy edits on Proxy & Accounts.
  await click('代理与账号')
  await page.getByPlaceholder('site.example.com').fill('Unsaved.Example.ORG')
  await click('添加账号')
  await page.getByLabel('用户名').fill('draftuser')

  // Finding #02 & #03 regression:
  // 1) Enter unsaved admin username & password edits on Panel Settings.
  await click('面板设置')
  await page.getByText(`用户 ${initUser} 登录成功`).waitFor()
  // Finding #04 regression: verify password label uses UTF-8 bytes ("12–72 字节") and test 24/25 Chinese chars (72/75 bytes).
  const adminUserField = page.getByLabel(/管理员用户名/)
  const nextPwdField = page.getByLabel('新登录密码 · 12–72 字节（留空仅修改用户名）')
  await nextPwdField.fill('测'.repeat(24))
  await page.getByText('密码长度符合要求（72 字节）').waitFor()
  await nextPwdField.fill('测'.repeat(25))
  await page.getByText('当前 75 字节，需为 12–72 字节').waitFor()
  assert.equal(await page.getByRole('button', { name: '保存登录凭据', exact: true }).isDisabled(), true)

  await adminUserField.fill('draft_user_keep')
  await nextPwdField.fill(nextPwd)

  // 2) Pressing Ctrl+S (Windows) and Meta+S (macOS) inside credentials form must NOT invoke /api/apply.
  applyRequests = 0
  await adminUserField.focus()
  await page.keyboard.press('Control+s')
  await page.evaluate(() => {
    document.activeElement?.dispatchEvent(new KeyboardEvent('keydown', { key: 's', metaKey: true, bubbles: true, cancelable: true }))
  })
  await page.waitForTimeout(150)
  assert.equal(applyRequests, 0, 'Ctrl+S / Meta+S inside credentials form triggered /api/apply!')

  // 3) Saving unchanged panel path "/" must preserve unsaved username & password drafts.
  await click('保存面板路径')
  await page.getByText('面板路径已更新为 /').waitFor()
  assert.equal(await adminUserField.inputValue(), 'draft_user_keep')
  assert.equal(await nextPwdField.inputValue(), nextPwd)

  // 4) Canceling a path change that would navigate away must prompt and preserve unsaved credentials.
  let canceledPrompt = false
  page.once('dialog', d => { canceledPrompt = true; d.dismiss() })
  await page.getByPlaceholder('/panel-abc/').fill('/panel-cancel/')
  await click('保存面板路径')
  assert.equal(canceledPrompt, true, 'expected confirm dialog before navigating away with unsaved credentials')
  assert.equal(page.url(), 'http://127.0.0.1:17891/')
  assert.equal(await adminUserField.inputValue(), 'draft_user_keep')
  assert.equal(await nextPwdField.inputValue(), nextPwd)

  // 5) Proxy edits must still be intact.
  await click('代理与账号')
  assert.equal(await page.getByPlaceholder('site.example.com').inputValue(), 'Unsaved.Example.ORG')
  assert.equal(await page.getByLabel('用户名').inputValue(), 'draftuser')

  // 6) Return to Panel Settings and finish saving BOTH username + spaced password (after restoring path input to /).
  await click('面板设置')
  await page.getByPlaceholder('/panel-abc/').fill('/')
  await click('保存面板路径')
  await page.getByText('面板路径已更新为 /').waitFor()
  assert.equal(await adminUserField.inputValue(), 'draft_user_keep')
  await adminUserField.fill(nextUser)
  await page.getByLabel(/当前登录密码/).fill(pwd)
  await page.getByLabel('确认新密码').fill(nextPwd)
  await click('保存登录凭据')
  await page.getByText(`已更新管理员用户名（${nextUser}）与登录密码，其他登录会话已注销`).waitFor()

  // Test 2FA QR generation and custom panel path navigation (confirm dialog for dirty proxy edits).
  await click('生成绑定二维码')
  await page.locator('svg[aria-label="2FA 二维码"]').waitFor()
  await click('取消')

  // Verify 3x-ui style Panel Listen IP/Port card, System Garbage Cleanup, and Log Retention/Clear on Panel Settings.
  const listenIpInput = page.getByLabel('面板监听 IP')
  assert.equal(await listenIpInput.inputValue(), '127.0.0.1')
  await page.getByRole('button', { name: '0.0.0.0 (全部IPv4)', exact: true }).click()
  assert.equal(await listenIpInput.inputValue(), '0.0.0.0')
  await click('还原修改')
  assert.equal(await listenIpInput.inputValue(), '127.0.0.1')

  await click('扫描可清理空间')
  await page.getByText(/扫描完成/).waitFor()

  await page.getByLabel('日志最长保留时间').selectOption('14')
  await click('保存保留策略')
  await page.getByText('日志最长保留时间已设为 14 天，超期历史日志已自动裁剪').waitFor()
  await click('查看服务运行日志')
  await click('收起服务运行日志')

  page.once('dialog', d => d.accept())
  await page.getByPlaceholder('/panel-abc/').fill('/panel-v15/')
  await click('保存面板路径')
  await page.waitForURL('http://127.0.0.1:17891/panel-v15/')
  await page.locator('.hero').waitFor()
  const rootResp = await page.request.get('http://127.0.0.1:17891/')
  assert.equal(rootResp.status(), 404)

  // Test Proxy & Accounts + TLS protocol version + QUIC toggle + password visibility + Ctrl+S / Meta+S on Proxy page.
  await click('代理与账号')
  await page.getByPlaceholder('site.example.com').fill('Example.ORG')
  const tlsSelectProxy = page.getByLabel('TLS 握手协议版本')
  assert.equal(await tlsSelectProxy.inputValue(), 'tls1.2')
  await tlsSelectProxy.selectOption('tls1.3')
  assert.equal(await tlsSelectProxy.inputValue(), 'tls1.3')
  const quicCheckbox = page.getByLabel(/启用 HTTP\/3 \(QUIC\)/)
  assert.equal(await quicCheckbox.isChecked(), true)
  await click('添加账号')
  await page.getByLabel('用户名').fill('alice')
  await page.getByPlaceholder('如：手机 / 家用').fill('phone')
  const pwdInput = page.getByPlaceholder('留空保留原密码')
  assert.equal(await pwdInput.getAttribute('type'), 'text')
  assert.equal((await pwdInput.inputValue()).length, 32)
  await page.getByTitle('隐藏密码').click()
  assert.equal(await pwdInput.getAttribute('type'), 'password')

  // Test random account + password generation (card-level button, per-field random username, per-row random credentials).
  await page.locator('.card-head').getByRole('button', { name: '随机生成账号', exact: true }).click()
  const randItem = page.locator('.account-item').nth(1)
  const randUserInput = randItem.getByLabel('用户名')
  const randPwdInput = randItem.getByPlaceholder('留空保留原密码')
  const genUser1 = await randUserInput.inputValue()
  const genPwd1 = await randPwdInput.inputValue()
  assert.match(genUser1, /^u_[a-z0-9]{8}$/, `unexpected random username: ${genUser1}`)
  assert.equal(genPwd1.length, 32, 'expected 32-char random password')
  assert.equal(await randPwdInput.getAttribute('type'), 'text')
  assert.notEqual(genUser1, 'alice')

  // Single-field random username regenerates username only while keeping password intact.
  await randItem.getByRole('button', { name: '随机账号名', exact: true }).click()
  const genUser2 = await randUserInput.inputValue()
  assert.match(genUser2, /^u_[a-z0-9]{8}$/)
  assert.notEqual(genUser2, genUser1)
  assert.equal(await randPwdInput.inputValue(), genPwd1)

  // Per-row「随机账密」regenerates BOTH username and password simultaneously.
  await randItem.getByRole('button', { name: '随机账密', exact: true }).click()
  const genUser3 = await randUserInput.inputValue()
  const genPwd3 = await randPwdInput.inputValue()
  assert.match(genUser3, /^u_[a-z0-9]{8}$/)
  assert.notEqual(genUser3, genUser2)
  assert.equal(genPwd3.length, 32)
  // Verify explicit <label for> on password field and inline duplicate-username warning.
  const randPwdByLabel = randItem.getByLabel('密码 · 至少 12 位', { exact: true })
  assert.equal(await randPwdByLabel.inputValue(), genPwd3)
  await randUserInput.fill('alice')
  await randItem.getByText('该用户名与其他账号重复').waitFor()
  await randUserInput.fill(genUser3)

  await click('网站部署')
  await page.getByLabel('网站标题').fill('验证网站')
  await page.locator('.preview').getByText('验证网站').waitFor()
  await click('静态网站')
  await page.locator('input[type="file"]').setInputFiles({
    name: 'landing.html',
    mimeType: 'text/html',
    buffer: Buffer.from('<!doctype html><html lang="zh"><body><h1>单页静态站点</h1></body></html>'),
  })
  await page.getByText('已暂存 landing.html，请保存并应用').waitFor()
  await click('内置模板')
  await click('证书管理')
  assert.equal(await page.getByLabel('TLS 握手协议版本').inputValue(), 'tls1.3')
  await page.getByText('未开启（无 DNS 证书）').waitFor()
  await page.getByText('sudo naive tools').waitFor()
  await click('核心管理')
  await click('代理与账号')
  assert.equal(await page.locator('.account-item').first().getByLabel('用户名').inputValue(), 'alice')

  // Verify BOTH Windows Ctrl+S and macOS Meta+S dispatch proxy apply() when on Proxy & Accounts page,
  // and auto-commit a typed-but-unadded extra domain + show immediate duplicate primary domain warning.
  await page.getByPlaceholder('node2.example.org').fill('node2.example.org')
  page.on('dialog', d => d.accept())
  applyRequests = 0
  await page.getByPlaceholder('site.example.com').focus()
  await page.keyboard.press('Control+s')
  await page.getByText('请先在核心管理中安装 Linux 核心').waitFor()
  assert.equal(applyRequests, 1, 'Ctrl+S on proxy page should dispatch /api/apply')
  await page.locator('.domain-chip', { hasText: 'node2.example.org' }).waitFor()

  await page.getByPlaceholder('site.example.com').fill('node2.example.org')
  await page.getByText('主服务域名与附加域名 node2.example.org 重复，请修改或移除重复项').waitFor()
  await page.getByPlaceholder('site.example.com').fill('Example.ORG')

  await page.evaluate(() => {
    document.activeElement?.dispatchEvent(new KeyboardEvent('keydown', { key: 's', metaKey: true, bubbles: true, cancelable: true }))
  })
  await page.waitForTimeout(250)
  assert.equal(applyRequests, 2, 'Meta+S on proxy page should dispatch /api/apply')

  // Mobile 390x844 overflow check across all 6 tabs.
  await page.setViewportSize({ width: 390, height: 844 })
  for (const name of ['概览', '代理与账号', '网站部署', '证书管理', '核心管理', '面板设置']) {
    await click(name)
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), name + ' overflow')
  }

  // Logout and re-login under custom path with NEW username + NEW spaced password.
  await click('退出登录')
  await page.getByLabel('管理员用户名').waitFor()
  await page.getByLabel('管理员用户名').fill(nextUser)
  await page.getByLabel('管理员密码').fill(nextPwd.trim())
  await click('登录')
  await page.getByText('用户名或口令错误').waitFor()

  await page.getByLabel('管理员密码').fill(nextPwd)
  await click('登录')
  await page.locator('.hero').waitFor()
  await page.locator('.line', { hasText: '管理员账号' }).getByText(nextUser).waitFor()
  assert.deepEqual(errors, [])
  console.log('Browser smoke passed')
} finally {
  await browser?.close()
  if (proc.exitCode === null) {
    proc.kill()
    await new Promise(ok => proc.once('exit', ok))
  }
  rmSync(dir, { recursive: true, force: true })
}
