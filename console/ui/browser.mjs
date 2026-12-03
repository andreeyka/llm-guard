const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
import fs from 'node:fs';import assert from 'node:assert/strict';
const urls=JSON.parse(fs.readFileSync(process.env.PORTAL_BROWSER_DIR + '/urls.json'));
const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,args:['--no-sandbox']});
const context=await browser.newContext({ignoreHTTPSErrors:true});const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
try{
await page.goto(urls.l);await page.locator('#console-key').fill('fixture-console-key');await page.getByRole('button',{name:'Войти',exact:true}).click({noWaitAfter:true});await page.waitForSelector('.brand');
if(await page.getByRole('button',{name:'Пропустить',exact:true}).count())await page.getByRole('button',{name:'Пропустить',exact:true}).click();
await page.goto(urls.l+'#/flows/fixture/request');await page.waitForTimeout(350);assert(!(await page.locator('body').innerText()).includes('ada@lab.test'));
await page.getByRole('checkbox',{name:'Раскрыть значения'}).check();await page.waitForFunction(()=>document.body.innerText.includes('ada@lab.test'));console.log('L reveal opt-in PASS');
await page.reload();await page.waitForSelector('.brand');assert.equal(await page.locator('#console-key').count(),0);
const cookies=await context.cookies(urls.l);assert(cookies.some(c=>c.name==='__Host-llmguard'&&c.httpOnly&&c.secure));
console.log('L cookie survives reload PASS');
// Every Web UI v2 screen renders without JS errors or stale-route notices.
const screens = {
  'policy': 'Политика и режимы', 'rules': 'Группы и правила', 'rules?tab=health': 'Здоровье и конфликты',
  'rulesets': 'Источники правил', 'rules/builder': 'Live Playground', 'exceptions': 'Исключения',
  'rule-report': 'Анализ правил по журналу', 'stats': 'Обработка запросов', 'playground?sample=mail%20ada%40lab.example.com&rules=email': 'Playground каталога',
};
for (const [route, heading] of Object.entries(screens)) {
  await page.goto(urls.l + '#/' + route);
  await page.locator('main').getByText(heading, { exact: true }).first().waitFor();
  await page.waitForFunction(() => !/Загрузка…|Проверка…/.test(document.querySelector('main').innerText), null, { timeout: 60000 });
  const content = await page.locator('main').innerText();
  assert(!content.includes('Раздел не найден'), route + ': ' + content);
  assert(!/rule already exists|Неизвестная операция API/.test(content), route + ': ' + content);
  console.log(route, content.slice(0, 200).replace(/\s+/g, ' '));
}
assert.deepEqual(errors, []);
console.log('L Web UI v2 screens PASS');

const maskOptions = page.getByRole('radiogroup', { name: 'Режим маскирования в Playground' });
const emailFinding = page.locator('.playground-findings tbody tr').filter({ has: page.getByRole('link', { name: 'email', exact: true }) });
for (const mode of ['Alias', 'Redact', 'Token', 'По каталогу']) {
  await maskOptions.getByRole('radio', { name: mode, exact: true }).click();
  await emailFinding.getByText(mode === 'По каталогу' ? 'Token' : mode, { exact: true }).first().waitFor();
  const masked = await page.locator('.masked-output').innerText();
  const restored = await page.locator('.restored-output').innerText();
  assert(!masked.includes('ada@lab.example.com'));
  assert.equal(masked.includes('[dlp:'), mode === 'Token' || mode === 'По каталогу');
  if (mode === 'Redact') assert.equal(restored, masked);
  else assert.equal(restored, 'mail ada@lab.example.com');
}
console.log('L Playground mask modes PASS');

// Gateway mode: the header has no mask style selector; #/policy switches
// the gateway to Observe for an hour, the header warns, and a rollback to
// revision #1 clears it.
const header = page.locator('header.top'), pill = header.locator('.mode-pill');
await page.goto(urls.l + '#/policy');
await header.getByRole('link', { name: 'rev #1', exact: true }).waitFor();
assert.equal(await pill.count(), 0);
assert(!(await header.innerText()).includes('Classic'));
await page.locator('.gateway-mode').getByRole('button', { name: 'Сменить', exact: true }).click();
const switcher = page.getByRole('form', { name: 'Смена режима шлюза' });
await switcher.getByRole('radio', { name: 'Observe', exact: true }).click();
await switcher.getByLabel('Срок действия').selectOption({ label: '1 час' });
await switcher.getByLabel('Причина (в журнал аудита)').fill('browser e2e observe');
await switcher.getByRole('button', { name: 'Применить', exact: true }).click();
await switcher.waitFor({ state: 'detached' });
await pill.filter({ hasText: 'Observe' }).locator('.ttl').waitFor();
await header.getByRole('link', { name: 'rev #2', exact: true }).waitFor();
assert.equal(await pill.locator('strong').innerText(), 'Observe');
console.log('L gateway mode Observe with TTL PASS');
await page.goto(urls.l + '#/policy?section=revisions');
const revisions = page.locator('main table tbody');
await revisions.locator('tr', { hasText: 'текущая' }).filter({ hasText: '#2' }).waitFor();
await revisions.getByRole('button', { name: 'Откатить к #1', exact: true }).click();
await page.getByLabel('Причина отката').fill('browser e2e rollback');
await revisions.getByRole('button', { name: 'Откатить к #1?', exact: true }).click();
await header.getByRole('link', { name: 'rev #3', exact: true }).waitFor();
await pill.waitFor({ state: 'detached' });
const rollbackRow = revisions.locator('tr', { hasText: 'текущая' });
await rollbackRow.filter({ hasText: 'browser e2e rollback' }).waitFor();
assert.match(await rollbackRow.innerText(), /^#3/);
console.log('L policy rollback to rev #1 PASS');

// Visual Rule Builder: a token_prefix rule with passing examples is saved,
// reopens after reload and joins the catalog.
const ruleID = 'acme_browser_token', token = 'acme_live_Q7vR2mK9xT4wB8nL3pZ6';
await page.goto(urls.l + '#/rules/builder');
const builder = page.locator('main .builder-page');
await builder.getByRole('heading', { name: 'Новое правило', exact: true }).waitFor();
// Field labels also carry hints and errors, so match the label caption itself.
const field = name => builder.locator('label.field').filter({ has: page.locator('.field-label').getByText(name, { exact: true }) }).locator('input').first();
await field('Название').fill('ACME browser token');
await field('ID').fill(ruleID);
await builder.getByRole('radio', { name: /Префикс \/ Токен/ }).click();
const prefixes = builder.getByPlaceholder('sk-live-, sk-test-');
await prefixes.fill('acme_live_');
await prefixes.press('Enter');
await builder.locator('.chip-item', { hasText: 'acme_live_' }).waitFor();
const examples = builder.locator('.examples-col');
await examples.nth(0).getByRole('button', { name: '+ Пример', exact: true }).click();
await examples.nth(0).locator('.example-row input').fill(token);
await examples.nth(1).getByRole('button', { name: '+ Пример', exact: true }).click();
await examples.nth(1).locator('.example-row input').fill('acme_live_short');
await builder.locator('.builder-card', { hasText: 'Встроенные юнит-тесты' }).getByText('2/2 проходят', { exact: true }).waitFor();
assert.equal(await examples.locator('.ex-badge.ok').count(), 2);
await builder.getByPlaceholder('Текст / код / JSON для проверки').fill('deploy with ' + token + ' today');
const playground = builder.locator('.playground');
await playground.locator('.badge.ok', { hasText: 'валидно' }).waitFor();
await playground.locator('.inspector mark.hit.mine', { hasText: token }).first().waitFor();
assert.match(await builder.locator('details.compiled pre').textContent(), /acme_live_/);
console.log('L rule builder live preview PASS');
const create = builder.getByRole('button', { name: 'Создать правило', exact: true });
await page.waitForFunction(() => [...document.querySelectorAll('.savebar button')].some(b => b.textContent === 'Создать правило' && !b.disabled));
await create.click();
await page.waitForURL(new RegExp('#/rules/builder\\?id=' + ruleID));
await builder.getByText('сохранено и применено').or(builder.getByRole('heading', { name: 'Правило ACME browser token' })).first().waitFor();
await header.getByRole('link', { name: 'rev #4', exact: true }).waitFor();
await page.reload();
await builder.getByRole('heading', { name: 'Правило ACME browser token', exact: true }).waitFor();
assert.equal(await field('ID').inputValue(), ruleID);
await builder.locator('.chip-item', { hasText: 'acme_live_' }).waitFor();
assert.equal(await builder.locator('.examples-col').nth(0).locator('.example-row input').inputValue(), token);
console.log('L rule builder save and reload PASS');
await page.goto(urls.l + '#/rules?custom=1&q=' + ruleID);
await page.locator('main .rule-list').getByText(ruleID).first().waitFor();
assert((await page.locator('main .rule-list').innerText()).includes('ACME browser token'));
console.log('L custom rule in catalog PASS');
await page.screenshot({path:process.env.PORTAL_BROWSER_DIR + '/deep.png',fullPage:true});
await page.goto(urls.m);await page.locator('#console-key').fill('fixture-management-key');await page.getByRole('button',{name:'Войти',exact:true}).click({noWaitAfter:true});await page.waitForSelector('.brand');assert(!(await page.evaluate(()=>JSON.stringify({...localStorage,...sessionStorage}))).includes('fixture-management-key'));await page.reload();await page.waitForSelector('#console-key');console.log('M reload and storage PASS');
await page.goto(urls.mc);await page.waitForFunction(()=>document.querySelector('#status').textContent==='ready');let frame=page.frames().find(f=>f.url().startsWith(urls.s));assert(frame);await frame.waitForSelector('.brand');
await page.evaluate(async()=>{const r=await fetch('/v0/management/llm-guard/ticket/revoke',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer fixture-management-key'},body:JSON.stringify({schema:1,instance_id:'fixture',ticket_id:lastTicket.id})});if(!r.ok)throw Error('revoke '+r.status)});
await frame.evaluate(()=>location.hash='#/stats');await frame.waitForSelector('.login');console.log('S ticket cascade browser PASS');
assert.deepEqual(errors,[]);console.log('No JS errors PASS');
}finally{await browser.close()}
