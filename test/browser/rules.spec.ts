import fs from 'node:fs/promises'
import { expect, test } from '@playwright/test'

// Rules catalog (Master-Detail), rule page, health, playground and settings
// on the fixture console (test/browser/fixture/main.go): the built-in catalog
// plus the grouped "people" rule-set, whose group mixes actions
// (person_badge observes) and mask capabilities (person_badge has no alias source).
const consoleKey = '5eed'.repeat(16)
const instance = 'fixture'
const bearer = { Authorization: 'Bearer ' + consoleKey }

test.beforeEach(async ({ page }) => {
  const errors: string[] = []
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()) })
  page.on('pageerror', e => errors.push(e.message))
  ;(page as any).errors = errors
  // HTTP console remembers the bearer key in localStorage.
  await page.addInitScript(([name, key]) => {
    if (location.protocol === 'http:') localStorage.setItem(name, key)
  }, [`llm-guard:key:L:${instance}:/api/`, consoleKey])
})
test.afterEach(async ({ page }) => {
  expect((page as any).errors).toEqual([])
})

const ruleRow = (page, id: string) => page.locator('.r-row').filter({ has: page.locator(`a[href="#/rules/${id}"]`) })
const rowActionCell = (row) => row.locator('> :nth-child(3)')
const rowMaskCell = (row) => row.locator('> :nth-child(4)')

// mutatePolicy executes a Portal API v2 mutation with the current expected_version.
async function mutatePolicy(page, path: string, body: Record<string, unknown>) {
  const res = await page.request.get(`/api/policy?schema=1&instance_id=${instance}`, { headers: bearer })
  expect(res.ok()).toBe(true)
  const policy = await res.json()
  const put = await page.request.put(`/api/${path}`, {
    headers: { ...bearer, 'Content-Type': 'application/json' },
    data: { schema: 1, instance_id: instance, expected_version: policy.version, ...body },
  })
  expect(put.ok()).toBe(true)
}

// resetPeople restores the "people" group, its rules and security switches to defaults.
async function resetPeople(page) {
  await mutatePolicy(page, 'rules/group-action', { group: 'people', action: '' })
  await mutatePolicy(page, 'rules/group-mask', { group: 'people', mask_mode: '' })
  await mutatePolicy(page, 'rules/action', { rules: ['person_login', 'person_mail', 'person_badge'], action: '' })
  await mutatePolicy(page, 'rules/mask', { rules: ['person_login', 'person_mail', 'person_badge'], mask_mode: '' })
}

test('single 4-item header has no global mode, profile or revision chips', async ({ page }) => {
  await page.goto('/#/rules')
  const header = page.locator('header.top')
  await expect(header).toBeVisible()
  await expect(header).not.toHaveClass(/\bembedded\b/)
  await expect(header.locator('.tabs.main-nav a')).toHaveText(['Обмены', 'Правила', 'Проверка', 'Настройки'])
  await expect(header.locator('.tabs')).toHaveCount(1)
  await expect(header.locator('.mode-pill, .chip.profile')).toHaveCount(0)
  await expect(header).not.toContainText(/rev #\d+|Classic|Aliases|Потеряно:|Оповещения:/i)
  await expect(header.getByRole('button', { name: 'Выйти', exact: true })).toBeVisible()
  // No second top tab row in rules view; legacy #/policy route is gone.
  await expect(page.locator('main .tabs')).toHaveCount(0)
  await page.goto('/#/policy')
  await expect(page.locator('main .notice')).toContainText('Раздел не найден')
})

test('sidebar selects groups and Вся группа strip switches actions and hides Чем заменять', async ({ page }) => {
  await resetPeople(page)
  await page.goto('/#/rules')

  const sidebar = page.locator('.rules-sidebar')
  const peopleItem = sidebar.locator('a.sidebar-item', { hasText: 'People & Logins' })
  await expect(peopleItem).toBeVisible()
  await peopleItem.click()
  await expect(page).toHaveURL(/#\/rules\?group=people$/)
  await expect(page.locator('.rules-main h1')).toHaveText('People & Logins')

  const strip = page.locator('.policy-strip')
  const groupActions = strip.getByRole('radiogroup', { name: 'Вся группа:' })
  const groupMasks = strip.getByRole('radiogroup', { name: 'Чем заменять:' })

  const login = ruleRow(page, 'person_login')
  const mail = ruleRow(page, 'person_mail')
  const badge = ruleRow(page, 'person_badge')

  // Initial catalog state: person_login/person_mail enforce (token), person_badge YAML-observes (—).
  await expect(groupActions.getByRole('radio', { name: 'Маскировать', exact: true })).toHaveAttribute('aria-checked', 'true')
  await expect(groupMasks.getByRole('radio', { name: 'Маркер', exact: true })).toHaveAttribute('aria-checked', 'true')
  await expect(rowActionCell(badge).locator('.dd-trigger')).toContainText('Наблюдать')
  await expect(rowMaskCell(badge)).toHaveText('—')

  // Switching group to Наблюдать hides Чем заменять and renders — on inherited rule rows.
  await groupActions.getByRole('radio', { name: 'Наблюдать', exact: true }).click()
  await expect(groupMasks).toHaveCount(0)
  await expect(strip).toContainText('Только запись в журнал — текст провайдеру не меняется')
  for (const row of [login, mail, badge]) {
    await expect(rowActionCell(row).locator('.dd-trigger')).toContainText('Наблюдать')
    await expect(rowMaskCell(row)).toHaveText('—')
  }

  // Switching group to Выкл keeps Чем заменять hidden and renders — on inherited rule rows.
  await groupActions.getByRole('radio', { name: 'Выкл', exact: true }).click()
  await expect(groupMasks).toHaveCount(0)
  await expect(strip).toContainText('Правила группы отключены и не проверяют трафик')
  for (const row of [login, mail, badge]) {
    await expect(rowActionCell(row).locator('.dd-trigger')).toContainText('Выкл')
    await expect(rowMaskCell(row)).toHaveText('—')
  }

  // Switching back to Маскировать restores Чем заменять and upgrades YAML-observe/disabled rules.
  await groupActions.getByRole('radio', { name: 'Маскировать', exact: true }).click()
  await expect(groupMasks).toBeVisible()
  for (const row of [login, mail, badge]) {
    await expect(rowActionCell(row).locator('.dd-trigger')).toContainText('Маскировать')
    await expect(rowMaskCell(row).locator('.dd-trigger')).toContainText('Маркер')
  }

  // Group mask mode Псевдоним reaches alias-capable rules; person_badge keeps Маркер.
  await groupMasks.getByRole('radio', { name: 'Псевдоним', exact: true }).click()
  await expect(rowMaskCell(login).locator('.dd-trigger')).toContainText('Псевдоним')
  await expect(rowMaskCell(mail).locator('.dd-trigger')).toContainText('Псевдоним')
  await expect(rowMaskCell(badge).locator('.dd-trigger')).toContainText('Маркер')

  // Persists across reload.
  await page.reload()
  await expect(rowActionCell(badge).locator('.dd-trigger')).toContainText('Маскировать')
  await expect(rowMaskCell(login).locator('.dd-trigger')).toContainText('Псевдоним')
  await expect(rowMaskCell(badge).locator('.dd-trigger')).toContainText('Маркер')

  await resetPeople(page)
})

test('rule dropdowns override action and mask, reset via Как у группы, and search filters rules', async ({ page }) => {
  await resetPeople(page)
  await page.goto('/#/rules?group=people')

  const login = ruleRow(page, 'person_login')
  const badge = ruleRow(page, 'person_badge')

  // Initially inherited: no своё tag, no .overridden class.
  await expect(login.locator('.r-custom-tag')).toHaveCount(0)
  await expect(rowActionCell(login).locator('.dd-trigger')).not.toHaveClass(/\boverridden\b/)

  // Override action on person_login -> shows своё tag, .overridden trigger, and — in mask column.
  await rowActionCell(login).locator('.dd-trigger').click()
  await rowActionCell(login).getByRole('menuitemradio', { name: 'Наблюдать', exact: true }).click()
  await expect(login.locator('.r-custom-tag')).toHaveText('своё')
  await expect(rowActionCell(login).locator('.dd-trigger')).toHaveClass(/\boverridden\b/)
  await expect(rowActionCell(login).locator('.dd-trigger')).toContainText('Наблюдать')
  await expect(rowMaskCell(login)).toHaveText('—')

  // Reset action via Как у группы (...).
  await rowActionCell(login).locator('.dd-trigger').click()
  await rowActionCell(login).getByRole('menuitem', { name: /^Как у группы \(Маскировать\)$/ }).click()
  await expect(login.locator('.r-custom-tag')).toHaveCount(0)
  await expect(rowActionCell(login).locator('.dd-trigger')).not.toHaveClass(/\boverridden\b/)
  await expect(rowActionCell(login).locator('.dd-trigger')).toContainText('Маскировать')

  // Override mask mode on person_login -> shows своё tag + tinted .overridden trigger.
  await rowMaskCell(login).locator('.dd-trigger').click()
  await rowMaskCell(login).getByRole('menuitemradio', { name: 'Затереть', exact: true }).click()
  await expect(login.locator('.r-custom-tag')).toHaveText('своё')
  await expect(rowMaskCell(login).locator('.dd-trigger')).toHaveClass(/\boverridden\b/)
  await expect(rowMaskCell(login).locator('.dd-trigger')).toHaveClass(/\bmask-redact\b/)
  await expect(rowMaskCell(login).locator('.dd-trigger')).toContainText('Затереть')

  // Reset mask mode via Как у группы (...).
  await rowMaskCell(login).locator('.dd-trigger').click()
  await rowMaskCell(login).getByRole('menuitem', { name: /^Как у группы \(Маркер\)$/ }).click()
  await expect(login.locator('.r-custom-tag')).toHaveCount(0)
  await expect(rowMaskCell(login).locator('.dd-trigger')).not.toHaveClass(/\boverridden\b/)
  await expect(rowMaskCell(login).locator('.dd-trigger')).toContainText('Маркер')

  // Search filters rules and updates group counts.
  const search = page.locator('.rules-sidebar input[type="search"]')
  await search.fill('person_badge')
  await expect(page.locator('.r-row')).toHaveCount(1)
  await expect(badge).toBeVisible()
  await search.fill('')
  await expect(page.locator('.r-row')).toHaveCount(3)
})

test('sidebar switches to exceptions, rulesets and health without a second top tab row', async ({ page }) => {
  await page.goto('/#/rules')
  const sidebar = page.locator('.rules-sidebar')

  await sidebar.locator('a.sidebar-item', { hasText: /^Исключения/ }).click()
  await expect(page).toHaveURL(/#\/rules\?view=exceptions$/)
  await expect(page.locator('.rules-main h1')).toHaveText('Исключения')
  await expect(page.locator('header.top .tabs')).toHaveCount(1)
  await expect(page.locator('main .tabs')).toHaveCount(0)

  await sidebar.locator('a.sidebar-item', { hasText: /^Наборы правил/ }).click()
  await expect(page).toHaveURL(/#\/rules\?view=rulesets$/)
  await expect(page.locator('.rules-main h1')).toHaveText('Наборы правил')
  await expect(page.locator('.ruleset-card', { hasText: 'People' })).toBeVisible()
  await expect(page.locator('main .tabs')).toHaveCount(0)

  await sidebar.locator('a.sidebar-item', { hasText: /^Диагностика$/ }).click()
  await expect(page).toHaveURL(/#\/rules\?view=health$/)
  await expect(page.locator('.rules-main h1')).toHaveText('Диагностика')
  await expect(page.locator('.kpi', { hasText: 'Ожидаемые уступки' })).toBeVisible()
  await expect(page.locator('main .tabs')).toHaveCount(0)
})

test('the rule page shows the detector, datasets, mask config and controls', async ({ page }) => {
  await resetPeople(page)
  await page.goto('/#/rules/person_login')
  await expect(page.getByRole('heading', { name: /Person login/ })).toBeVisible()
  // Entity types and tags are apart, and a tag repeating a type is dropped.
  await expect(page.locator('.label-row', { hasText: 'Типы сущностей' }).locator('.tag')).toHaveText(['username'])
  await expect(page.locator('.label-row', { hasText: 'Теги' }).locator('.tag')).toHaveText(['#shell'])
  const def = page.locator('.rule-definition')
  await expect(def.locator('pre.pattern')).toContainText('login=(?P<v>[a-z]{4,20})')
  await expect(def).toContainText('есть источник')
  await expect(def.locator('.examples-col').first()).toContainText('login=adalovelace')
  await expect(page.locator('.rule-page-controls').getByRole('radio', { name: 'Псевдоним', exact: true })).toBeEnabled()

  // person_badge has no alias source: when enforcing, Псевдоним is disabled.
  await page.goto('/#/rules/person_badge')
  await page.locator('.rule-page-controls').getByRole('radio', { name: 'Маскировать', exact: true }).click()
  await expect(page.locator('.rule-page-controls').getByRole('radio', { name: 'Псевдоним', exact: true })).toBeDisabled()
  await page.locator('.rule-page-controls').getByRole('button', { name: 'Как у группы', exact: true }).click()

  await page.goto('/#/rules/city_dictionary')
  const dataset = page.locator('.dataset').first()
  await expect(dataset).toContainText('cities')
  await expect(dataset).toContainText('ищет по нему')
  await expect(dataset.locator('tr').first()).toContainText('Москва')
})

test('top-level playground switches mask modes and shows masked and restored output', async ({ page }) => {
  await resetPeople(page)
  await page.goto('/#/rules/person_login')
  await expect(page.locator('.rule-definition')).toBeVisible()
  await page.getByRole('link', { name: 'Открыть в «Проверке»', exact: true }).click()
  await expect(page).toHaveURL(/#\/playground\?sample=login%3Dadalovelace&rules=person_login/)
  await expect(page.getByRole('heading', { name: 'Проверка', exact: true })).toBeVisible()
  await expect(page.locator('textarea')).toHaveValue('login=adalovelace')

  const modeGroup = page.getByRole('radiogroup', { name: 'Способ замены:' })
  await expect(modeGroup.getByRole('radio')).toHaveText(['Как настроено сейчас', 'Маркер', 'Псевдоним', 'Затереть'])

  const findings = page.locator('.playground-findings')
  await expect(findings.locator('tr', { hasText: 'person_login' })).toContainText('Маркер')
  await expect(page.locator('.masked-output')).toContainText('login=[dlp:')
  await expect(page.locator('.restored-output')).toHaveText('login=adalovelace')
  await expect(page.getByText('Ответ восстанавливается полностью')).toBeVisible()
  await expect(page.locator('.inspected-rule[data-rule="person_login"]')).toContainText('Правило побеждает в каталоге')

  await modeGroup.getByRole('radio', { name: 'Псевдоним', exact: true }).click()
  await expect(findings.locator('tr', { hasText: 'person_login' })).toContainText('Псевдоним')
  await expect(page.locator('.masked-output')).not.toContainText('adalovelace')
  await expect(page.locator('.masked-output')).not.toContainText('[dlp:')
  await expect(page.locator('.restored-output')).toHaveText('login=adalovelace')

  await modeGroup.getByRole('radio', { name: 'Затереть', exact: true }).click()
  await expect(findings.locator('tr', { hasText: 'person_login' })).toContainText('Затереть')
  await expect(page.locator('.masked-output')).toContainText('[USERNAME]')
  await expect(page.locator('.restored-output')).toContainText('[USERNAME]')
  await expect(page.getByText(/«Затереть» не восстанавливается/)).toBeVisible()

  await modeGroup.getByRole('radio', { name: 'Маркер', exact: true }).click()
  await expect(findings.locator('tr', { hasText: 'person_login' })).toContainText('Маркер')
  await expect(page.locator('.masked-output')).toContainText('login=[dlp:')
  await expect(page.locator('.restored-output')).toHaveText('login=adalovelace')

  await expect(page.locator('.notice.danger, .danger-text')).toHaveCount(0)
})

test('health links open the playground with the whole probe text', async ({ page }) => {
  await page.goto('/#/rules?view=health')
  const shadowed = page.locator('.report-section', { has: page.getByRole('heading', { name: /Затенённые правила/ }) })
  const row = shadowed.locator('tbody tr', { hasText: 'jwt_token' }).first()
  await expect(row).toBeVisible()
  await expect(shadowed).not.toContainText('Shadowed by')
  await expect(page.locator('.health')).not.toContainText('duplicate_pattern')
  await row.getByRole('link', { name: 'Открыть в «Проверке»', exact: true }).click()
  await expect(page).toHaveURL(/#\/playground\?/)
  const sample = new URL(page.url().replace('#/', '')).searchParams.get('sample') || ''
  expect(sample).not.toContain('…')
  expect(sample).toMatch(/^Authorization: Bearer eyJ[\w.-]+$/)
  await expect(page.locator('.inspected-rule[data-rule="jwt_token"]')).toContainText('Значение забирает правило gl_jwt')
  await expect(page.locator('.restored-output')).toHaveText(sample)
  // Expected tier fallbacks are counted apart from warnings.
  await page.goto('/#/rules?view=health')
  await expect(page.locator('.kpi', { hasText: 'Ожидаемые уступки' })).toBeVisible()
})

test('settings shows accurate security copy, toggles settings and exports YAML v2', async ({ page }) => {
  await page.goto('/#/settings')
  await expect(page.getByRole('heading', { name: 'Настройки', exact: true })).toBeVisible()

  const providerCard = page.locator('.security-card', { hasText: 'Запретить передачу токенов удалённых MCP-серверов' })
  await expect(providerCard).toContainText('Отклонять (HTTP 422) запросы, в которых клиент передаёт провайдеру токен авторизации внешнего MCP-сервера или коннектора.')
  const auditCard = page.locator('.security-card', { hasText: 'Обязательная запись в журнал' })
  await expect(auditCard).toContainText('Синхронно записывать события в журнал и отклонять запрос, если журнал недоступен или не смог сохранить запись.')

  const providerToggle = providerCard.getByRole('switch')
  const wasChecked = (await providerToggle.getAttribute('aria-checked')) === 'true'
  await providerToggle.click()
  await expect(providerToggle).toHaveAttribute('aria-checked', String(!wasChecked))
  await expect(providerCard).toContainText(`provider_credentials: ${!wasChecked ? 'block' : 'allow'}`)
  await page.reload()
  await expect(providerCard.getByRole('switch')).toHaveAttribute('aria-checked', String(!wasChecked))

  // Restore original value.
  await providerCard.getByRole('switch').click()
  await expect(providerCard.getByRole('switch')).toHaveAttribute('aria-checked', String(wasChecked))

  // Export YAML v2 backup.
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Экспорт YAML', exact: true }).click(),
  ])
  expect(download.suggestedFilename()).toMatch(/^llm-guard-policy-v\d+\.yaml$/)
  const dlPath = await download.path()
  expect(dlPath).toBeTruthy()
  const yamlText = await fs.readFile(dlPath!, 'utf8')
  expect(yamlText).toContain('schema_version: 2')
  expect(yamlText).not.toMatch(/\bprofiles:|^\s*routes:/m)
})

test('the builder starts clean and names the field of each error', async ({ page }) => {
  await page.goto('/#/rules/builder')
  const builder = page.locator('main .builder-page')
  await expect(builder.getByRole('heading', { name: 'Новое правило', exact: true })).toBeVisible()
  await page.waitForTimeout(600)
  await expect(builder.locator('.danger-text, .error-list')).toHaveCount(0)
  // Radio groups are named, the tier group has no blank option.
  const tier = builder.getByRole('radiogroup', { name: 'Уровень приоритета' })
  await expect(tier.getByRole('radio')).toHaveText(['structured', 'vendor', 'contextual', 'generic'])
  await expect(builder.getByRole('radiogroup', { name: 'Категория' })).toBeVisible()
  await expect(builder.getByRole('radiogroup', { name: 'Действие' })).toBeVisible()
  const endpoints = await builder.getByLabel('Эндпоинт').locator('option').allTextContents()
  expect(new Set(endpoints).size).toBe(endpoints.length)
  // An edited rule without prefixes reports the prefixes field, not the ID.
  await builder.locator('label.field', { hasText: 'Название' }).locator('input').fill('Fixture key')
  const prefixes = builder.locator('label.field', { has: page.getByPlaceholder('sk-live-, sk-test-') })
  await expect(prefixes.locator('.danger-text')).toContainText('prefixes')
  await expect(builder.locator('label.field', { hasText: /^ID/ }).locator('.danger-text')).toHaveCount(0)
})

test('the rule report pluralizes exchanges and dates', async ({ page }) => {
  await page.goto('/#/rule-report')
  await expect(page.locator('main p.muted').first()).toHaveText(/По журналу за срок хранения: \d+ (обмен|обмена|обменов)\./)
  const text = await page.locator('main p.muted').first().innerText()
  const n = Number(text.match(/: (\d+)/)![1])
  const form = n % 10 === 1 && n % 100 !== 11 ? 'обмен' : [2, 3, 4].includes(n % 10) && ![12, 13, 14].includes(n % 100) ? 'обмена' : 'обменов'
  expect(text).toContain(`${n} ${form}.`)
  await page.goto('/#/rules/email')
  await expect(page.getByText(/За срок хранения журнала/)).not.toHaveText(/\.\.$/)
})
