import { expect, test } from '@playwright/test'

test('historical rule links select the precise UTF-8 occurrence on both sides', async ({ page }) => {
  await page.goto('/#/rules')
  await page.locator('article').filter({has:page.getByRole('heading',{name:'email',exact:true})}).getByRole('link', {name: 'Последнее срабатывание'}).click()
  await expect(page).toHaveURL(/\/findings\/second-domain/)
  const card = page.locator('.flow-detail')
  await expect(card.locator('mark')).toHaveText(['lab.test', '[dlp:domain:O88xZYid]'])
  // Only the second identical address in the same field follows "повтор".
  await expect(card.locator('pre').first()).toContainText('повтор ada@lab.test')
  expect(await card.locator('mark').first().evaluate(el => el.previousSibling?.textContent)).toContain('повтор ada@')
  await expect(card).toContainText('Поток получен не полностью')
  await expect(card.locator('img')).toHaveCount(0)
  await page.reload()
  await expect(card.locator('mark')).toHaveText(['lab.test', '[dlp:domain:O88xZYid]'])
  await card.getByRole('link', {name:'YAML правила'}).click()
  await expect(page.locator('pre')).toContainText('synthetic-before-reload')
  await page.goto('/#/rules')
  await page.locator('article').filter({has:page.getByRole('heading',{name:'email',exact:true})}).getByRole('link', {name:'Все срабатывания'}).click()
  const filtered = page.url()
  await page.locator('a[href*="/findings/first-login"]').click()
  await expect(card.locator('mark')).toHaveText(['ada','[dlp:login:7P-l_po_]'])
  await page.goBack()
  await expect(page).toHaveURL(filtered)
  await page.goto('/#/flows/expired/findings/expired-hit')
  await expect(page.getByRole('status')).toContainText('Запись отсутствует')
})

test('metadata-only and masked records disclose no originals', async ({page}) => {
  const response = await page.request.get('/api/flows/masked')
  expect(response.ok()).toBe(true)
  expect(await response.text()).not.toMatch(/ada@lab\.test|leo@other\.test/)
  await page.goto('/#/flows/masked/findings/masked-hit')
  await expect(page.locator('.flow-detail')).toContainText('[dlp:login:7P-l_po_]@[dlp:domain:O88xZYid]')
  await expect(page.locator('body')).not.toContainText('ada@lab.test')
})

test('blocked exchange shows its policy decision and the dashboard reports dropped records', async ({page}) => {
  await page.goto('/#/flows/current/detail')
  await expect(page.locator('.flow-detail')).toContainText('Заблокировано')
  await expect(page.locator('.flow-detail')).toContainText('unsupported_operation')
  await expect(page.locator('header')).toContainText('Потеряно: 3')
})
