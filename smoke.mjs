import { chromium } from 'playwright-core'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { resolve } from 'node:path'
import { randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
const dir = mkdtempSync(resolve(tmpdir(), 'navie-test-'))
const bin = resolve(process.argv[2] || 'navie.exe')
const pwd = randomBytes(16).toString('hex')
const nextPwd = randomBytes(16).toString('hex')
const env = { ...process.env, NAVIE_HOME: dir, NAVIE_ADDR: '127.0.0.1:17891' }
execFileSync(bin, ['reset'], { env, input: pwd })
const proc = spawn(bin, [], { env, windowsHide: true })
let browser
try {
  await new Promise((ok, no) => { proc.stderr.once('data', ok); proc.once('exit', no) })
  browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'chrome', headless: true })
  const page = await browser.newPage()
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  page.setDefaultTimeout(5000)
  await page.goto('http://127.0.0.1:17891')
  await page.locator('input').fill(pwd)
  const click = name => page.getByRole('button', { name, exact: true }).click()
  await click('登录')
  await page.locator('.hero').waitFor()
  // Verify panel version 1.1.0 is displayed.
  await page.locator('.line', { hasText: '面板版本' }).getByText('1.1.0').waitFor()
  // Test in-UI admin password change.
  await page.getByLabel('当前口令').fill(pwd)
  await page.getByLabel('新口令 · 12–72 位').fill(nextPwd)
  await page.getByLabel('确认新口令').fill(nextPwd)
  await click('更新口令')
  await page.getByText('管理员口令已更新，其他登录会话已注销').waitFor()

  await click('代理与账号')
  await page.getByPlaceholder('site.example.com').fill('Example.ORG')
  await click('添加账号')
  await page.getByLabel('用户名').fill('alice')
  // Newly added account password must be revealed by default and toggleable.
  const pwdInput = page.getByPlaceholder('留空保留原密码')
  assert.equal(await pwdInput.getAttribute('type'), 'text')
  assert.equal((await pwdInput.inputValue()).length, 32)
  await page.getByTitle('隐藏密码').click()
  assert.equal(await pwdInput.getAttribute('type'), 'password')

  await click('网站部署')
  await page.getByLabel('网站标题').fill('验证网站')
  await page.locator('.preview').getByText('验证网站').waitFor()
  await click('证书管理')
  await click('核心管理')
  await click('代理与账号')
  assert.equal(await page.getByLabel('用户名').inputValue(), 'alice')
  page.on('dialog', d => d.accept())
  await click('保存并应用')
  await page.getByText('请先在核心管理中安装 Linux 核心').waitFor()
  await page.setViewportSize({ width: 390, height: 844 })
  for (const name of ['概览', '代理与账号', '网站部署', '证书管理', '核心管理']) {
    await click(name)
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), name + ' overflow')
  }
  await click('退出登录')
  await page.getByLabel('管理员口令').waitFor()
  // Verify login works with the newly changed password.
  await page.locator('input').fill(nextPwd)
  await click('登录')
  await page.locator('.hero').waitFor()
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
