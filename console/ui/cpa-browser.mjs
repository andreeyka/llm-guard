// Run against the patched CPA + S5 MC stand, with fixture credentials only.
import assert from 'node:assert/strict'
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright')
const mc = process.env.MC_URL, cpa = process.env.CPA_URL, listener = process.env.LISTENER_URL
const key = process.env.CPA_TEST_KEY
assert(mc && cpa && listener && key)
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH, args: ['--no-sandbox'] })
try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  const page = await context.newPage(), errors = []
  let session = '', revoked = 0
  page.on('pageerror', e => errors.push(e.message))
  page.on('request', r => {
    if (r.url().startsWith(listener)) {
      const authorization = r.headers().authorization || ''
      assert(!authorization.includes(key), 'management key reached listener')
      assert(!r.url().includes(key), 'credential in URL')
      if (authorization) session = authorization.replace(/^Bearer /, '')
    }
  })
  page.on('response', r => { if (r.url().endsWith('/ticket/revoke') && r.status() === 200) revoked++ })
  await page.goto(mc)
  await page.getByRole('button', { name: 'Change', exact: true }).click()
  await page.locator('input[type=url]').fill(cpa)
  await page.getByPlaceholder('Enter the management key').fill(key)
  await page.getByText('Remember password', { exact: true }).click()
  await page.getByRole('button', { name: 'Login', exact: true }).click()
  await page.getByText('llm-guard', { exact: true }).click()
  await page.getByText('LLM Guard · Scoped', { exact: true }).click()
  await page.getByRole('button', { name: 'Open portal S', exact: true }).click()
  const sFrame = page.frameLocator('iframe')
  await sFrame.locator('.brand').waitFor()
  await sFrame.locator('header.top.embedded').waitFor()
  assert.equal(await sFrame.getByRole('button', { name: 'Выйти', exact: true }).count(), 0)
  assert.equal(await page.locator('iframe').getAttribute('src'), listener + '/console/')
  assert(session && session !== key, 'missing scoped bearer')
  const active = await context.request.get(listener + '/api/status?schema=1&instance_id=stand', { headers: { Authorization: 'Bearer ' + session } })
  assert.equal(active.status(), 200)
  await page.screenshot({ path: process.env.PORTAL_BROWSER_DIR + '/cpa-s.png', fullPage: true })
  console.log('Actual MC S5 menu, TLS iframe, exchange and scoped API PASS')
  const debug = await context.request.get(cpa + '/v0/management/debug', { headers: { Authorization: 'Bearer ' + key } })
  assert.equal(debug.status(), 200)
  const previous = (await debug.json()).debug
  for (const value of [!previous, previous]) {
    const changed = await context.request.put(cpa + '/v0/management/debug', { headers: { Authorization: 'Bearer ' + key }, data: { value } })
    assert.equal(changed.status(), 200)
    await page.waitForTimeout(1000)
    const stillActive = await context.request.get(listener + '/api/status?schema=1&instance_id=stand', { headers: { Authorization: 'Bearer ' + session } })
    assert.equal(stillActive.status(), 200, 'reconfigure revoked scoped session')
  }
  console.log('Actual CPA reconfigure preserves listener and S bearer PASS')
  const revokeResponse = page.waitForResponse(r => r.url().endsWith('/ticket/revoke') && r.status() === 200)
  await page.getByText('LLM Guard', { exact: true }).click()
  const frame = page.frameLocator('iframe[title="LLM Guard"]')
  await frame.locator('#console-key').fill(key)
  await frame.getByRole('button', { name: 'Войти', exact: true }).click()
  await frame.locator('.brand').waitFor()
  await frame.locator('header.top.embedded').waitFor()
  assert.equal(await frame.getByRole('button', { name: 'Выйти', exact: true }).count(), 0)
  await frame.getByRole('link', { name: 'Правила', exact: true }).click()
  await frame.getByRole('button', { name: '+ Своё правило', exact: true }).or(frame.getByRole('link', { name: '+ Своё правило', exact: true })).waitFor()
  await revokeResponse
  assert(revoked > 0, 'MC navigation did not revoke ticket')
  const denied = await context.request.get(listener + '/api/status?schema=1&instance_id=stand', { headers: { Authorization: 'Bearer ' + session } })
  assert.equal(denied.status(), 401)
  console.log('Actual CPA M resources, rule editor capability and S navigation revocation PASS')
  await page.reload()
  await page.getByPlaceholder('Enter the management key').waitFor()
  assert.equal(await page.getByPlaceholder('Enter the management key').inputValue(), '')
  console.log('S5 removes previously remembered key; reload requires login PASS')
  if (process.env.S13_CONSOLE_KEY) {
    const local = await context.newPage()
    await local.goto(listener + '/console/')
    await local.locator('#console-key').fill(process.env.S13_CONSOLE_KEY)
    await local.getByRole('button', { name: 'Войти', exact: true }).click()
    await local.locator('.brand').waitFor()
    await local.reload()
    await local.locator('.brand').waitFor()
    assert.equal(await local.locator('#console-key').count(), 0)
    assert((await context.cookies(listener)).some(c => c.name === '__Host-llmguard' && c.httpOnly && c.secure))
    await local.close()
    console.log('Actual plugin L uses cookie and survives reload PASS')
  }
  assert.deepEqual(errors, [])
} finally { await browser.close() }
