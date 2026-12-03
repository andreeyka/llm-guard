import { expect, test } from '@playwright/test'

// Rules catalog, rule page, health and playground on the fixture console
// (test/browser/fixture/main.go): the built-in catalog plus the grouped
// "people" rule-set, whose group mixes actions (person_badge observes) and
// mask capabilities (person_badge has no alias source).
const consoleKey = '5eed'.repeat(16)
const instance = 'fixture'

test.beforeEach(async ({ page }) => {
  const errors: string[] = []
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()) })
  page.on('pageerror', e => errors.push(e.message))
  ;(page as any).errors = errors
  // A returning editor: the key is remembered and the signature prompt was seen.
  await page.addInitScript(([name, key]) => {
    if (location.protocol === 'http:') localStorage.setItem(name, key)
    localStorage.setItem('llm-guard:actor', 'e2e')
  }, [`llm-guard:key:L:${instance}:/api/`, consoleKey])
})
test.afterEach(async ({ page }) => {
  expect((page as any).errors).toEqual([])
})

const peopleCard = page => page.locator('.group-card[data-group="people"]')
const ruleRow = (page, id: string) => page.locator('.rule-row').filter({ has: page.locator(`a[href="#/rules/${id}"]`) })

// reset returns the people group and its rules to the catalog defaults.
async function reset(page) {
  await page.goto('/#/rules?source=people')
  const card = peopleCard(page)
  await expect(card).toBeVisible()
  for (const button of await card.getByRole('button', { name: 'сбросить', exact: true }).all()) {
    await button.click()
    await expect(page.locator('.notice.ok')).toBeVisible()
  }
}

test('the header and policy page have no global mode or mask style switcher', async ({ page }) => {
  await page.goto('/#/rules')
  const header = page.locator('header.top')
  await expect(header.getByRole('link', { name: /rev #\d+/ })).toBeVisible()
  await expect(header).not.toContainText('Classic')
  await expect(header).not.toContainText('Aliases')
  await expect(header.locator('.mode-pill')).toHaveCount(0)
  await page.goto('/#/policy')
  await expect(page.getByRole('heading', { name: 'Политика и режимы' })).toBeVisible()
  await expect(page.locator('.gateway-mode')).toHaveCount(0)
})

test('a group with mixed rules selects no action or mask mode', async ({ page }) => {
  await reset(page)
  const card = peopleCard(page)
  const actions = card.getByRole('radiogroup', { name: /^Действие группы/ })
  await expect(actions.getByRole('radio', { checked: true })).toHaveCount(0)
  await expect(actions.locator('.mixed-note')).toHaveText('Enforce 2 · Observe 1')
  await expect(card).toHaveClass(/act-mixed/)
  // Every rule masks with a token by default: the group is uniform.
  const masks = card.getByRole('radiogroup', { name: /^Маскирование группы/ })
  await expect(masks.getByRole('radio', { name: 'Token', exact: true })).toHaveAttribute('aria-checked', 'true')
})

test('group and rule mask modes switch, persist and reset', async ({ page }) => {
  await reset(page)
  const card = peopleCard(page)
  const masks = card.getByRole('radiogroup', { name: /^Маскирование группы/ })
  // Alias reaches the two rules with an alias source; person_badge keeps Token.
  await masks.getByRole('radio', { name: 'Alias', exact: true }).click()
  await expect(page.locator('.notice.ok')).toContainText('маскирование Alias')
  await expect(masks.getByRole('radio', { checked: true })).toHaveCount(0)
  await expect(masks.locator('.mixed-note')).toHaveText('Token 1 · Alias 2')
  // The source filter keeps the group open across the reload.
  await page.reload()
  const login = ruleRow(page, 'person_login'), badge = ruleRow(page, 'person_badge')
  await expect(login.getByRole('radio', { name: 'Alias', exact: true })).toHaveAttribute('aria-checked', 'true')
  await expect(badge.getByRole('radio', { name: 'Token', exact: true })).toHaveAttribute('aria-checked', 'true')
  await expect(badge.getByRole('radio', { name: 'Alias', exact: true })).toBeDisabled()

  // A rule override wins over the group and resets back to it.
  await login.getByRole('radio', { name: 'Redact', exact: true }).click()
  await expect(page.locator('.notice.ok')).toContainText('Правило person_login: маскирование Redact')
  await expect(login.getByRole('radio', { name: 'Redact', exact: true })).toHaveAttribute('aria-checked', 'true')
  await login.getByRole('button', { name: 'сбросить', exact: true }).click()
  await expect(login.getByRole('radio', { name: 'Alias', exact: true })).toHaveAttribute('aria-checked', 'true')

  // A temporary group switch records its TTL.
  await page.getByLabel('Срок переключения').selectOption({ label: '1 час' })
  await masks.getByRole('radio', { name: 'Redact', exact: true }).click()
  await expect(page.locator('.notice.ok')).toContainText('на 1 час')
  await expect(card.locator('.override')).toContainText('маскирование на')
  await reset(page)
  await expect(masks.getByRole('radio', { name: 'Token', exact: true })).toHaveAttribute('aria-checked', 'true')
})

test('filters open matching groups and expand-all acts on visible groups', async ({ page }) => {
  await page.goto('/#/rules?q=person_')
  const card = peopleCard(page)
  await expect(card.getByRole('button', { name: 'Свернуть', exact: true })).toBeVisible()
  await expect(card.locator('.rule-row')).toHaveCount(3)
  const all = page.getByRole('button', { name: 'Свернуть все', exact: true })
  await all.click()
  await expect(card.locator('.rule-row')).toHaveCount(0)
  await page.getByRole('button', { name: 'Раскрыть все', exact: true }).click()
  await expect(card.locator('.rule-row')).toHaveCount(3)
  await page.goto('/#/rules?state=observe&source=people')
  await expect(peopleCard(page).locator('.rule-row')).toHaveCount(1)
})

test('the rule page shows the detector, datasets, mask config and controls', async ({ page }) => {
  await page.goto('/#/rules/person_login')
  await expect(page.getByRole('heading', { name: /Person login/ })).toBeVisible()
  // Entity types and tags are apart, and a tag repeating a type is dropped.
  await expect(page.locator('.label-row', { hasText: 'Типы сущностей' }).locator('.tag')).toHaveText(['username'])
  await expect(page.locator('.label-row', { hasText: 'Теги' }).locator('.tag')).toHaveText(['#shell'])
  const def = page.locator('.rule-definition')
  await expect(def.locator('pre.pattern')).toContainText('login=(?P<v>[a-z]{4,20})')
  await expect(def).toContainText('есть источник')
  await expect(def.locator('.examples-col').first()).toContainText('login=adalovelace')
  await expect(page.locator('.rule-page-controls').getByRole('radio', { name: 'Alias', exact: true })).toBeEnabled()

  await page.goto('/#/rules/person_badge')
  await expect(page.locator('.rule-page-controls').getByRole('radio', { name: 'Alias', exact: true })).toBeDisabled()

  await page.goto('/#/rules/city_dictionary')
  const dataset = page.locator('.dataset').first()
  await expect(dataset).toContainText('cities')
  await expect(dataset).toContainText('ищет по нему')
  await expect(dataset.locator('tr').first()).toContainText('Москва')
})

test('the playground opens from the rule page with masked and restored text', async ({ page }) => {
  await page.goto('/#/rules/person_login')
  await page.getByRole('link', { name: 'Открыть в Playground', exact: true }).click()
  await expect(page).toHaveURL(/#\/playground\?sample=login%3Dadalovelace&rules=person_login/)
  await expect(page.locator('textarea')).toHaveValue('login=adalovelace')
  const findings = page.locator('.playground-findings')
  await expect(findings.locator('tr', { hasText: 'person_login' })).toContainText('Token')
  await expect(page.locator('.masked-output')).toContainText('login=[dlp:')
  await expect(page.locator('.restored-output')).toHaveText('login=adalovelace')
  await expect(page.getByText('Ответ восстанавливается полностью')).toBeVisible()
  await expect(page.locator('.inspected-rule[data-rule="person_login"]')).toContainText('Правило побеждает в каталоге')
  await expect(page.locator('.notice.danger, .danger-text')).toHaveCount(0)
})

test('health links open the playground with the whole probe text', async ({ page }) => {
  await page.goto('/#/rules?tab=health')
  const shadowed = page.locator('.report-section', { has: page.getByRole('heading', { name: /Затенённые правила/ }) })
  const row = shadowed.locator('tbody tr', { hasText: 'jwt_token' }).first()
  await expect(row).toBeVisible()
  await expect(shadowed).not.toContainText('Shadowed by')
  await expect(page.locator('.health')).not.toContainText('duplicate_pattern')
  await row.getByRole('link', { name: 'Открыть в Playground', exact: true }).click()
  await expect(page).toHaveURL(/#\/playground\?/)
  const sample = new URL(page.url().replace('#/', '')).searchParams.get('sample') || ''
  expect(sample).not.toContain('…')
  expect(sample).toMatch(/^Authorization: Bearer eyJ[\w.-]+$/)
  await expect(page.locator('.inspected-rule[data-rule="jwt_token"]')).toContainText('Значение забирает правило gl_jwt')
  await expect(page.locator('.restored-output')).toHaveText(sample)
  // Expected tier fallbacks are counted apart from warnings.
  await page.goto('/#/rules?tab=health')
  await expect(page.locator('.kpi', { hasText: 'Ожидаемые уступки' })).toBeVisible()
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
