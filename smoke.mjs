import { chromium } from 'playwright-core'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { resolve } from 'node:path'
import { randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'

const dir = mkdtempSync(resolve(tmpdir(), 'navie-test-'))
const bin = resolve(process.argv[2] || 'navie.exe')
const initUser = 'adm_init01'
const nextUser = 'ops_admin9'
const pwd = randomBytes(16).toString('hex')
const nextPwd = randomBytes(16).toString('hex')
const env = { ...process.env, NAVIE_HOME: dir, NAVIE_ADDR: '127.0.0.1:17891' }
execFileSync(bin, ['reset', '-u', initUser], { env, input: pwd })
assert.equal(execFileSync(bin, ['user'], { env }).toString().trim(), initUser)
const proc = spawn(bin, [], { env, windowsHide: true })
let browser
try {
  await new Promise((ok, no) => { proc.stderr.once('data', ok); proc.once('exit', no) })
  browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'chrome', headless: true })
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } })
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  page.setDefaultTimeout(5000)

  await page.goto('http://127.0.0.1:17891/')
  // Verify dark/light mode toggle before login.
  await page.getByRole('button', { name: '深色模式', exact: true }).click()
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-darkmode')), 'true')
  await page.getByRole('button', { name: '浅色模式', exact: true }).click()
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-darkmode')), 'false')

  const click = name => page.getByRole('button', { name, exact: true }).click()

  // Wrong username rejected with generic error and username preserved.
  await page.getByLabel('管理员用户名').fill('wrong_user')
  await page.getByLabel('管理员密码').fill(pwd)
  await click('登录')
  await page.getByText('用户名或口令错误').waitFor()
  assert.equal(await page.getByLabel('管理员用户名').inputValue(), 'wrong_user')

  // Correct username + password login succeeds.
  await page.getByLabel('管理员用户名').fill(initUser)
  await page.getByLabel('管理员密码').fill(pwd)
  await click('登录')
  await page.locator('.hero').waitFor()
  await page.locator('.line', { hasText: '面板版本' }).getByText('1.4.0').waitFor()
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

  // Verify saving panel settings (same path /) does NOT wipe unsaved Proxy & Accounts edits.
  await click('代理与账号')
  await page.getByPlaceholder('site.example.com').fill('Unsaved.Example.ORG')
  await click('添加账号')
  await page.getByLabel('用户名').fill('draftuser')
  await click('面板设置')
  await page.getByText(`用户 ${initUser} 登录成功`).waitFor()
  await click('保存面板路径')
  await page.getByText('面板路径已更新为 /').waitFor()
  await click('代理与账号')
  assert.equal(await page.getByPlaceholder('site.example.com').inputValue(), 'Unsaved.Example.ORG')
  assert.equal(await page.getByLabel('用户名').inputValue(), 'draftuser')

  // Test 2FA QR generation and custom panel path navigation (confirm dialog for dirty edits).
  await click('面板设置')
  await click('生成绑定二维码')
  await page.locator('svg[aria-label="2FA 二维码"]').waitFor()
  await click('取消')

  page.once('dialog', d => d.accept())
  await page.getByPlaceholder('/panel-abc/').fill('/panel-v14/')
  await click('保存面板路径')
  await page.waitForURL('http://127.0.0.1:17891/panel-v14/')
  await page.locator('.hero').waitFor()
  const rootResp = await page.request.get('http://127.0.0.1:17891/')
  assert.equal(rootResp.status(), 404)

  // Update BOTH admin login username AND password inside Panel Settings.
  await click('面板设置')
  await page.getByLabel(/管理员用户名/).fill(nextUser)
  await page.getByLabel(/当前登录密码/).fill(pwd)
  await page.getByLabel(/新登录密码/).fill(nextPwd)
  await page.getByLabel('确认新密码').fill(nextPwd)
  await click('保存登录凭据')
  await page.getByText(`已更新管理员用户名（${nextUser}）与登录密码，其他登录会话已注销`).waitFor()

  // Test Proxy & Accounts + QUIC toggle + password visibility.
  await click('代理与账号')
  await page.getByPlaceholder('site.example.com').fill('Example.ORG')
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

  await click('网站部署')
  await page.getByLabel('网站标题').fill('验证网站')
  await page.locator('.preview').getByText('验证网站').waitFor()
  // Test direct single HTML file upload in Static Website mode.
  await click('静态网站')
  await page.locator('input[type="file"]').setInputFiles({
    name: 'landing.html',
    mimeType: 'text/html',
    buffer: Buffer.from('<!doctype html><html lang="zh"><body><h1>单页静态站点</h1></body></html>'),
  })
  await page.getByText('已暂存 landing.html，请保存并应用').waitFor()
  await click('内置模板')
  await click('证书管理')
  await click('核心管理')
  await click('代理与账号')
  assert.equal(await page.getByLabel('用户名').inputValue(), 'alice')

  page.on('dialog', d => d.accept())
  await click('保存并应用')
  await page.getByText('请先在核心管理中安装 Linux 核心').waitFor()

  // Mobile 390x844 overflow check across all 6 tabs.
  await page.setViewportSize({ width: 390, height: 844 })
  for (const name of ['概览', '代理与账号', '网站部署', '证书管理', '核心管理', '面板设置']) {
    await click(name)
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), name + ' overflow')
  }

  // Logout and re-login under custom path with NEW username + NEW password.
  await click('退出登录')
  await page.getByLabel('管理员用户名').waitFor()
  await page.getByLabel('管理员用户名').fill(nextUser)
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
