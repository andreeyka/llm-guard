import { expect, test } from '@playwright/test'

test.beforeEach(async ({ page }) => {
  const errors: string[] = []
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()) })
  page.on('pageerror', e => errors.push(e.message))
  ;(page as any).errors = errors
})
test.afterEach(async ({ page }) => {
  // Includes CSP violations: the viewer must run under script-src/style-src 'self'.
  expect((page as any).errors).toEqual([])
})

const ruleRow = (page, id: string) => page.locator(`tr[data-rule="${id}"]`)

test('historical rule links select the precise UTF-8 occurrence on both sides', async ({ page }) => {
  await page.goto('/#/rules')
  await ruleRow(page, 'email').getByRole('link', { name: 'Последнее', exact: true }).click()
  await expect(page).toHaveURL(/\/findings\/second-domain/)
  const card = page.locator('.card')
  await expect(card.locator('mark')).toHaveText(['lab.test', '[dlp:domain:O88xZYid]'])
  // Only the second identical address in the same field follows "повтор".
  await expect(card.locator('pre').first()).toContainText('повтор ada@lab.test')
  expect(await card.locator('mark').first().evaluate(el => el.previousSibling?.textContent)).toContain('повтор ada@')
  await expect(card).toContainText('Поток получен не полностью')
  await expect(card.locator('pre img')).toHaveCount(0)
  await page.reload()
  await expect(card.locator('mark')).toHaveText(['lab.test', '[dlp:domain:O88xZYid]'])
  await card.getByRole('link', { name: 'YAML правила' }).click()
  await expect(page.locator('pre')).toContainText('synthetic-before-reload')
  await page.goto('/#/rules')
  await ruleRow(page, 'email').getByRole('link', { name: 'Все', exact: true }).click()
  const filtered = page.url()
  await page.locator('a[href*="/findings/first-login"]').click()
  await expect(card.locator('mark')).toHaveText(['ada', '[dlp:login:7P-l_po_]'])
  await page.goBack()
  await expect(page).toHaveURL(filtered)
  await page.goto('/#/flows/expired/findings/expired-hit')
  await expect(page.getByRole('status')).toContainText('Запись отсутствует')
})

test('metadata-only and masked records disclose no originals', async ({ page }) => {
  for (const kind of ['original_request', 'sent_request', 'client_response']) {
    const response = await page.request.get('/api/v1/flows/masked/bodies/' + kind)
    expect(response.ok()).toBe(true)
    expect(await response.text()).not.toMatch(/ada@lab\.test|leo@other\.test/)
  }
  await page.goto('/#/flows/masked/findings/masked-hit')
  await expect(page.locator('.card')).toContainText('[dlp:login:7P-l_po_]@[dlp:domain:O88xZYid]')
  await expect(page.locator('body')).not.toContainText('ada@lab.test')
})

test('blocked exchange shows its policy decision and the header reports dropped records', async ({ page }) => {
  await page.goto('/#/flows/current/detail')
  await expect(page.locator('.card')).toContainText('Заблокировано')
  await expect(page.locator('.card')).toContainText('unsupported_operation')
  await expect(page.locator('header')).toContainText('Потеряно: 3')
})

test('size, local processing time and PII counts follow a request into its findings', async ({ page }) => {
  await page.goto('/#/stats')
  const summary = page.getByRole('region', { name: 'Обработка запросов' })
  await expect(summary.locator('.cards dd')).toHaveText(['4 из 51', '32 МиБ', '8 МиБ', '32 МиБ', '6,25 мс', '20 мс', '16'])
  await expect(summary.locator('.metric-coverage')).toHaveText(['Учтено 4 из 51', 'Учтено 4 из 51', 'Учтено 3 из 51'])
  await page.goto('/#/flows')
  const empty = page.getByRole('row').filter({ hasText: '/empty' })
  await expect(empty.getByRole('cell', { name: '0 Б', exact: true })).toBeVisible()
  await expect(empty.getByRole('cell', { name: '0 мкс', exact: true })).toBeVisible()
  const large = page.getByRole('row').filter({ hasText: '/large' })
  await expect(large.getByRole('cell', { name: '20 мс', exact: true })).toBeVisible()
  await large.click()
  await expect(page.locator('.card .request-size')).toContainText(/32 МиБ \(33\s554\s432 Б\)/)
  await expect(page.locator('.card .request-processing')).toContainText('20 мс')
  await expect(page.locator('.card .request-findings')).toContainText('0')
  await page.getByRole('link', { name: '← К списку обменов' }).click()
  await page.getByRole('link', { name: 'Правила', exact: true }).click()
  await ruleRow(page, 'email').getByRole('link', { name: 'Последнее', exact: true }).click()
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
  await expect(rows.first()).toContainText('/bulk/00')
  await page.getByLabel('На странице').selectOption('50')
  await expect(rows).toHaveCount(45)
  await page.getByLabel('Статус').selectOption('blocked')
  await expect(page.getByRole('status')).toContainText('Под фильтр ничего не попало')
  await page.goto('/#/flows?findings=1')
  await expect(rows).toHaveCount(2)
})

test('a long dialog opens on its latest messages and loads earlier ones on demand', async ({ page }) => {
  await page.goto('/#/flows/dialog')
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

test.describe('console behind a key', () => {
  test.use({ baseURL: 'https://127.0.0.1:19443', ignoreHTTPSErrors: true })

  test('signs in with the key, keeps it out of page scripts and signs out', async ({ page }) => {
    await page.goto('/')
    const form = page.locator('form.login-card')
    await expect(form.getByRole('heading', { name: 'Журнал LLM Guard' })).toBeVisible()
    await expect(page.locator('.top')).toHaveCount(0)
    expect((await page.request.get('/api/v1/flows')).status()).toBe(401)

    await form.getByLabel('Ключ').fill('ff'.repeat(32))
    await form.getByRole('button', { name: 'Войти' }).click()
    await expect(form.getByRole('alert')).toHaveText('Ключ не подошёл.')

    await form.getByLabel('Ключ').fill('5eed'.repeat(16))
    await form.getByRole('button', { name: 'Войти' }).click()
    await expect(page.locator('.top')).toBeVisible()
    await expect(page.locator('.list-pane')).toContainText('synthetic.test')
    expect(await page.evaluate(() => document.cookie)).toBe('')
    const cookies = await page.context().cookies()
    expect(cookies.map(c => [c.name, c.httpOnly, c.secure, c.sameSite])).toEqual([['__Host-llmguard', true, true, 'Strict']])
    expect(cookies[0].value).not.toContain('5eed5eed')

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
  ].map(s => ({ ...s, observed: 0, top_by: 'winner' }))
  await page.route('**/api/v1/alerts', r => r.fulfill({ json: { active: 0 } }))
  await page.route('**/api/v1/rule-report', r => r.fulfill({ json: { flows: 3, rules: stats } }))
  await page.route('**/api/v1/rules', r => r.fulfill({ json: [...stats.map(s => s.rule), 'winner'].map(id =>
    ({ id, active: true, action: id === 'trial' ? 'observe' : 'enforce' })) }))
  await page.route('**/api/v1/rules/*/analytics?*', r => r.fulfill({ json: {
    since: '2026-01-01T00:00:00Z', total: 0, flows: 0, masked: 0, observed: 0, restored: 0,
    values: 0, fingerprinted: 0, top: [], verdicts: {}, lost: 4, lost_to: [{ key: 'winner', count: 4 }],
  } }))
  await page.route('**/api/v1/rule-costs', r => r.fulfill({ json: { rules: [] } }))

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
