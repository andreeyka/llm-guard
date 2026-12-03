import { expect, test } from '@playwright/test'

// The fixture console key (test/browser/fixture/main.go). Model L always
// requires it: over plain HTTP the viewer keeps it as a remembered bearer key,
// over HTTPS it trades it for the __Host- session cookie.
const consoleKey = '5eed'.repeat(16)
const instance = 'fixture'
const bearer = { Authorization: 'Bearer ' + consoleKey }
// api builds a Portal API v2 read URL; reads always carry schema and instance_id.
const api = (path: string, query: Record<string, string> = {}) =>
  '/api/' + path + '?' + new URLSearchParams({ ...query, schema: '1', instance_id: instance })

test.beforeEach(async ({ page }) => {
  const errors: string[] = []
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()) })
  page.on('pageerror', e => errors.push(e.message))
  ;(page as any).errors = errors
  // The HTTP console restores a remembered key; the HTTPS one ignores it.
  await page.addInitScript(([name, key]) => { if (location.protocol === 'http:') localStorage.setItem(name, key) }, [`llm-guard:key:L:${instance}:/api/`, consoleKey])
})
test.afterEach(async ({ page }) => {
  // Includes CSP violations: the viewer must run under script-src/style-src 'self'.
  expect((page as any).errors).toEqual([])
})

// revealValues opts into disclosed originals; the choice lives only in memory.
async function revealValues(page) {
  await page.locator('.toolbar').getByRole('checkbox', { name: 'Раскрыть значения' }).check()
}

test('historical rule links select the precise UTF-8 occurrence on both sides', async ({ page }) => {
  await page.goto('/#/flows?rule=email')
  await revealValues(page)
  await expect(page.locator('.list-pane')).toContainText('Срабатывания правила email')
  await page.locator('.list-pane a[href*="/findings/second-domain"]').click()
  await expect(page).toHaveURL(/\/findings\/second-domain/)
  const card = page.locator('.card')
  await expect(card.locator('mark')).toHaveText(['lab.test', '[dlp:domain:O88xZYid]'])
  // Only the second identical address in the same field follows "повтор".
  await expect(card.locator('pre').first()).toContainText('повтор ada@lab.test')
  expect(await card.locator('mark').first().evaluate(el => el.previousSibling?.textContent)).toContain('повтор ada@')
  await expect(card).toContainText('Поток получен не полностью')
  await expect(card.locator('pre img')).toHaveCount(0)
  await page.reload()
  await revealValues(page)
  await expect(card.locator('mark')).toHaveText(['lab.test', '[dlp:domain:O88xZYid]'])
  await card.getByRole('link', { name: 'Версия правила' }).click()
  await expect(page).toHaveURL(/#\/rules\/email\/versions\/v1$/)
  await expect(page.locator('main .page')).toContainText('Версия каталога v1')
  await expect(page.locator('main .page pre')).toContainText('synthetic-before-reload')
  await page.goto('/#/flows?rule=email')
  await revealValues(page)
  const filtered = page.url()
  await page.locator('.list-pane a[href*="/findings/first-login"]').click()
  await expect(page).toHaveURL(/\/findings\/first-login\?rule=email$/)
  await expect(card.locator('mark')).toHaveText(['ada', '[dlp:login:7P-l_po_]'])
  await page.goBack()
  await expect(page).toHaveURL(filtered)
  // An expired record answers not_found; the card shows the problem instead of a body.
  await page.goto('/#/flows/expired/findings/expired-hit')
  await expect(page.locator('.card .notice')).toContainText('record missing')
  const errors = (page as any).errors as string[]
  errors.splice(0, errors.length, ...errors.filter(e => !/status of 404/.test(e)))
})

test('metadata-only and masked records disclose no originals', async ({ page }) => {
  // Even with reveal, a record written without originals serves only its masked copy.
  for (const kind of ['original_request', 'sent_request', 'client_response']) {
    const response = await page.request.get(api('flow-body', { flow: 'masked', kind, reveal: 'true' }), { headers: bearer })
    expect(response.ok()).toBe(true)
    expect(await response.text()).not.toMatch(/ada@lab\.test|leo@other\.test/)
  }
  await page.goto('/#/flows/masked/findings/masked-hit')
  await revealValues(page)
  await expect(page.locator('.card .finding')).toContainText('Не сохранено')
  await expect(page.locator('.card')).toContainText('[dlp:login:7P-l_po_]@[dlp:domain:O88xZYid]')
  await expect(page.locator('body')).not.toContainText('ada@lab.test')
})

test('blocked exchange shows its policy decision and settings KPI reports dropped records', async ({ page }) => {
  await page.goto('/#/flows/current/detail')
  await expect(page.locator('.card')).toContainText('Заблокировано')
  await expect(page.locator('.card')).toContainText('unsupported_operation')
  await expect(page.locator('header.top')).not.toContainText('Потеряно:')
  await page.goto('/#/settings')
  await expect(page.locator('.kpi-card', { hasText: 'Журнал на диске' })).toContainText('Потеряно: 3')
})

test('size, local processing time and PII counts follow a request into its findings', async ({ page }) => {
  await page.goto('/#/settings')
  const piiKpi = page.locator('.kpi-card', { hasText: 'Обработка PII' })
  await expect(piiKpi).toContainText('6,25 мс')
  await expect(piiKpi).toContainText('Запросов: 51 · Находок: 16')
  await piiKpi.getByRole('button', { name: 'Подробная статистика', exact: true }).click()
  const summary = page.locator('.panel', { has: page.getByRole('heading', { name: 'Подробная статистика обработки PII' }) })
  await expect(summary.locator('.cards dd')).toHaveText(['4 из 51', '32 МиБ', '8 МиБ', '32 МиБ', '6,25 мс', '20 мс', '16'])
  await expect(summary.locator('.metric-coverage')).toHaveText(['Учтено 4 из 51', 'Учтено 4 из 51', 'Учтено 3 из 51'])
  await expect(summary).toContainText('Потеряно записей3')
  // Request paths are reveal-only, so list rows are told apart by their sizes.
  await page.goto('/#/flows')
  const empty = page.getByRole('row').filter({ has: page.getByRole('cell', { name: '0 Б', exact: true }) })
  await expect(empty.getByRole('cell', { name: '0 мкс', exact: true })).toBeVisible()
  const large = page.getByRole('row').filter({ has: page.getByRole('cell', { name: '32 МиБ', exact: true }) })
  await expect(large.getByRole('cell', { name: '20 мс', exact: true })).toBeVisible()
  await large.click()
  await expect(page.locator('.card .request-size')).toContainText(/32 МиБ \(33\s554\s432 Б\)/)
  await expect(page.locator('.card .request-processing')).toContainText('20 мс')
  await expect(page.locator('.card .request-findings')).toContainText('0')
  await page.getByRole('link', { name: '← К списку обменов' }).click()
  await page.goto('/#/rules/email/hits')
  await page.locator('.list-pane a[href*="/findings/"]').first().click()
  await expect(page.locator('.card .request-size')).toContainText('121 Б')
  await expect(page.locator('.card .request-findings')).toContainText('8')
  await expect(page.locator('.card .request-processing')).toContainText('2,5 мс')
  await page.goto('/#/flows/current/detail')
  await expect(page.locator('.card .request-size')).toContainText('Неизвестен')
  await expect(page.locator('.card .request-findings')).toContainText('—')
  await expect(page.locator('.card .request-processing')).toContainText('—')
})

test('the exchange list loads in pages and keeps filters in the address', async ({ page }) => {
  await page.goto('/#/flows')
  const rows = page.locator('table.flows tbody tr')
  await expect(rows).toHaveCount(20)
  await page.getByRole('button', { name: 'Показать ещё 20' }).click()
  await expect(rows).toHaveCount(40)
  await page.getByRole('button', { name: 'Показать ещё 20' }).click()
  await expect(rows).toHaveCount(51)
  await expect(page.getByText('Показаны все записи: 51')).toBeVisible()
  await page.getByLabel('Эндпоинт').selectOption('bulk.test')
  await expect(page).toHaveURL(/endpoint=bulk\.test/)
  await expect(rows).toHaveCount(20)
  await expect(rows.first().locator('a[href="#/flows/bulk-00?endpoint=bulk.test"]')).toBeVisible()
  await page.getByLabel('На странице').selectOption('50')
  await expect(rows).toHaveCount(45)
  await page.getByLabel('Статус').selectOption('blocked')
  await expect(page.getByRole('status')).toContainText('Под фильтр ничего не попало')
  await page.goto('/#/flows?findings=1')
  await expect(rows).toHaveCount(2)
})

test('a long dialog opens on its latest messages and loads earlier ones on demand', async ({ page }) => {
  await page.goto('/#/flows/dialog')
  await revealValues(page)
  const card = page.locator('.card')
  const messages = card.locator('article.msg')
  await expect(messages).toHaveCount(10)
  await expect(card).toContainText('Сообщений: 62')
  await expect(messages.last()).toContainText('Вызов инструмента')
  await expect(messages.last()).toContainText('grep')
  await expect(messages.first()).toContainText('реплика 52')
  await expect(card.locator('.msg .ph').first()).toHaveText('[dlp:login:7P-l_po_]')
  await expect(card).not.toContainText('ada@lab.test')
  await card.getByRole('button', { name: 'Показать ещё 10 ранних' }).click()
  await expect(messages).toHaveCount(20)
  await expect(messages.first()).toContainText('реплика 42')
  await expect(card).toContainText('Ещё скрыто: 42')
  await card.getByRole('button', { name: 'Исходный' }).click()
  await expect(messages).toHaveCount(10)
  await expect(card).toContainText('реплика 60 от ada@lab.test')
  await card.getByRole('link', { name: 'Запрос', exact: true }).click()
  await expect(card.locator('details.body')).toHaveCount(2)
  await expect(card.locator('pre').last()).toContainText('"role": "system"')
})

test('standalone renders Выйти while embedded iframe omits Выйти and reserves MC safe padding', async ({ page }) => {
  await page.goto('/#/flows')
  const standaloneHeader = page.locator('header.top')
  await expect(standaloneHeader).toBeVisible()
  await expect(standaloneHeader).not.toHaveClass(/\bembedded\b/)
  await expect(standaloneHeader.getByRole('button', { name: 'Выйти', exact: true })).toBeVisible()

  // Simulate an embedded iframe (parent !== window) on the same origin while
  // keeping script-src/style-src 'self' CSP intact.
  await page.route('**/embed-host.html', r => r.fulfill({
    contentType: 'text/html',
    body: '<!doctype html><body style="margin:0"><iframe src="/#/flows" style="width:1440px;height:900px;border:0;display:block"></iframe></body>',
  }))
  await page.route('http://127.0.0.1:19081/', async r => {
    const res = await r.fetch()
    const headers = { ...res.headers() }
    if (headers['content-security-policy']) {
      headers['content-security-policy'] = headers['content-security-policy'].replace("frame-ancestors 'none'", "frame-ancestors 'self'")
    }
    await r.fulfill({ response: res, headers })
  })

  await page.goto('/embed-host.html')
  const frame = page.frameLocator('iframe')
  const embeddedHeader = frame.locator('header.top')
  await expect(embeddedHeader).toBeVisible()
  await expect(embeddedHeader).toHaveClass(/\bembedded\b/)
  await expect(frame.getByRole('button', { name: 'Выйти' })).toHaveCount(0)
  expect(await embeddedHeader.evaluate(el => getComputedStyle(el).paddingRight)).toBe('176px')

  // Header controls and the Обмены toolbar stay left-aligned clear of the top-right 176px MC pill zone.
  const rightMostHeaderEdge = await embeddedHeader.evaluate(el =>
    Math.max(...[...el.querySelectorAll('a, button, .status-pill')].map(n => n.getBoundingClientRect().right)))
  expect(rightMostHeaderEdge).toBeLessThanOrEqual(1440 - 176)

  const toolbarControlsEdge = await frame.locator('.toolbar').evaluate(el =>
    Math.max(...[...el.children].map(n => n.getBoundingClientRect().right)))
  expect(toolbarControlsEdge).toBeLessThanOrEqual(1440 - 176)
})

test.describe('console behind a key', () => {
  test.use({ baseURL: 'https://127.0.0.1:19443', ignoreHTTPSErrors: true })

  test('signs in with the key, keeps it out of page scripts and signs out', async ({ page }) => {
    await page.goto('/')
    const form = page.locator('form.login-card')
    await expect(form.getByRole('heading', { name: 'LLM Guard', exact: true })).toBeVisible()
    await expect(page.locator('.top')).toHaveCount(0)
    expect((await page.request.get(api('flows'))).status()).toBe(401)
    expect((await page.request.get(api('flows'), { headers: bearer })).status()).toBe(200)

    await form.getByLabel('Ключ').fill('ff'.repeat(32))
    await form.getByRole('button', { name: 'Войти' }).click()
    await expect(form.getByRole('alert')).toBeVisible()

    await form.getByLabel('Ключ').fill(consoleKey)
    await form.getByRole('button', { name: 'Войти' }).click()
    await expect(page.locator('.top')).toBeVisible()
    await expect(page.locator('.list-pane')).toContainText('synthetic.test')
    expect(await page.evaluate(() => document.cookie)).toBe('')
    expect(await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }))).not.toContain('5eed5eed')
    const cookies = await page.context().cookies()
    expect(cookies.map(c => [c.name, c.httpOnly, c.secure, c.sameSite])).toEqual([['__Host-llmguard', true, true, 'Strict']])
    expect(cookies[0].value).not.toContain('5eed5eed')
    await page.reload()
    await expect(page.locator('.top')).toBeVisible()

    await page.getByRole('button', { name: 'Выйти' }).click()
    await expect(form).toBeVisible()
    expect(await page.context().cookies()).toEqual([])

    // The viewer learns that it needs the key from 401 answers, which Chromium logs.
    const errors = (page as any).errors as string[]
    errors.splice(0, errors.length, ...errors.filter(e => !/status of 401/.test(e)))
  })
})

test('shadowed rules link from the report to their winners', async ({ page }) => {
  const stats = [
    { rule: 'full', masked: 0, lost: 4 },
    { rule: 'half', masked: 2, lost: 2 },
    { rule: 'below', masked: 3, lost: 2 },
    { rule: 'trial', masked: 0, lost: 4 },
  ].map(s => ({ ...s, observed: 0, covered: 0, values: 0, top_value: 0, false_values: 0, false_hits: 0, top_by: 'winner' }))
  const rules = [...stats.map(s => s.rule), 'winner'].map(id => ({ id, title: id, group: '', effective_action: id === 'trial' ? 'observe' : 'enforce' }))
  await page.route('**/api/alerts?*', r => r.fulfill({ json: { active: 0, items: [] } }))
  await page.route('**/api/rule-report?*', r => r.fulfill({ json: { flows: 3, rules: stats } }))
  await page.route('**/api/rules?*', r => r.fulfill({ json: { version: 1, groups: [], rules } }))
  await page.route('**/api/rule-analytics?*', r => r.fulfill({ json: {
    since: '2026-01-01T00:00:00Z', total: 0, flows: 0, masked: 0, observed: 0, covered: 0, restored: 0,
    values: 0, fingerprinted: 0, top: [], verdicts: {}, lost: 4, lost_to: [{ key: 'winner', count: 4 }],
  } }))
  await page.route('**/api/rule-costs?*', r => r.fulfill({ json: { rules: [] } }))
  await page.route('**/api/rule-detail?*', r => {
    const id = new URL(r.request().url()).searchParams.get('rule')
    r.fulfill({ json: { version: 1, rule: { ...rules.find(x => x.id === id), mask_mode: 'token', default_mask_mode: 'token', mask_modes: ['token', 'redact'], tags: [], entity_types: [] },
      datasets: [], wordlists: [], examples: { match: [], skip: [] } } })
  })

  await page.goto('/#/rule-report')
  const section = (title: string) => page.locator('.report-section').filter({ has: page.getByRole('heading', { name: new RegExp(title) }) })
  await expect(section('Полностью перекрыты').locator('tbody tr td:first-child')).toHaveText(['full'])
  await expect(section('Часто уступают').locator('tbody tr td:first-child')).toHaveText(['full', 'half'])
  await section('Полностью перекрыты').getByRole('link', { name: 'full', exact: true }).click()
  await expect(page.locator('.metrics')).toContainText('Перехвачено другими')
  await expect(page.locator('.metrics')).toContainText('100% всех совпадений')
  await expect(page.getByText('За срок хранения журнала правило ничего не нашло.')).toHaveCount(0)
  await page.locator('.breakdown').filter({ hasText: 'Уступает правилам' }).getByRole('link', { name: 'winner' }).click()
  await expect(page).toHaveURL(/#\/rules\/winner$/)
})
