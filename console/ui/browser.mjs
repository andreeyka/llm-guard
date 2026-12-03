const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
import fs from 'node:fs';import assert from 'node:assert/strict';
const urls=JSON.parse(fs.readFileSync(process.env.PORTAL_BROWSER_DIR + '/urls.json'));
const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,args:['--no-sandbox']});
const context=await browser.newContext({ignoreHTTPSErrors:true});const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
try{
await page.goto(urls.l);await page.locator('#console-key').fill('fixture-console-key');await page.getByRole('button',{name:'Войти',exact:true}).click({noWaitAfter:true});await page.waitForSelector('.brand');
await page.goto(urls.l+'#/flows/fixture/request');await page.waitForTimeout(350);assert(!(await page.locator('body').innerText()).includes('ada@lab.test'));
await page.locator('.toolbar').getByRole('checkbox',{name:'Раскрыть значения'}).check();await page.waitForFunction(()=>document.body.innerText.includes('ada@lab.test'));console.log('L reveal opt-in PASS');
await page.reload();await page.waitForSelector('.brand');assert.equal(await page.locator('#console-key').count(),0);
const cookies=await context.cookies(urls.l);assert(cookies.some(c=>c.name==='__Host-llmguard'&&c.httpOnly&&c.secure));
console.log('L cookie survives reload PASS');
// Every Zinc Web UI screen renders without JS errors or stale-route notices.
const screens = {
  'flows': 'Только с находками',
  'rules': 'Без группы',
  'rules?view=exceptions': 'Исключения',
  'rules?view=rulesets': 'Наборы правил',
  'rules?view=health': 'Диагностика',
  'rules/builder': 'Live Playground',
  'rule-report': 'Анализ правил по журналу',
  'settings': 'Настройки',
  'playground?sample=mail%20ada%40lab.example.com&rules=email': 'Проверка',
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
console.log('L Zinc Web UI screens PASS');

const maskOptions = page.getByRole('radiogroup', { name: 'Способ замены:' });
const emailFinding = page.locator('.playground-findings tbody tr').filter({ has: page.getByRole('link', { name: 'email', exact: true }) });
for (const mode of ['Псевдоним', 'Затереть', 'Маркер', 'Как настроено сейчас']) {
  await maskOptions.getByRole('radio', { name: mode, exact: true }).click();
  await emailFinding.getByText(mode === 'Как настроено сейчас' ? 'Маркер' : mode, { exact: true }).first().waitFor();
  const masked = await page.locator('.masked-output').innerText();
  const restored = await page.locator('.restored-output').innerText();
  assert(!masked.includes('ada@lab.example.com'));
  assert.equal(masked.includes('[dlp:'), mode === 'Маркер' || mode === 'Как настроено сейчас');
  if (mode === 'Затереть') assert.equal(restored, masked);
  else assert.equal(restored, 'mail ada@lab.example.com');
}
console.log('L Playground mask modes PASS');

// Standalone header has 4 tabs + Выйти and no mode/profile/revision chips.
const header = page.locator('header.top');
await header.locator('.tabs.main-nav a').nth(3).waitFor();
assert.deepEqual(await header.locator('.tabs.main-nav a').allInnerTexts(), ['Обмены', 'Правила', 'Проверка', 'Настройки']);
assert.equal(await header.locator('.mode-pill, .chip.profile').count(), 0);
assert(!(await header.innerText()).includes('Classic'));
assert(!(await header.innerText()).includes('rev #'));
await header.getByRole('button', { name: 'Выйти', exact: true }).waitFor();
assert(!(await header.evaluate(el => el.classList.contains('embedded'))));

// #/settings toggles security switches and exports YAML v2 backup.
await page.goto(urls.l + '#/settings');
const providerCard = page.locator('.security-card', { hasText: 'Запретить передачу токенов удалённых MCP-серверов' });
await providerCard.waitFor();
const providerSwitch = providerCard.getByRole('switch');
const wasChecked = (await providerSwitch.getAttribute('aria-checked')) === 'true';
await providerSwitch.click();
await providerCard.locator(`button[aria-checked="${!wasChecked}"]`).waitFor();
await page.reload();
await providerCard.locator(`button[aria-checked="${!wasChecked}"]`).waitFor();
await providerCard.getByRole('switch').click();
await providerCard.locator(`button[aria-checked="${wasChecked}"]`).waitFor();
const [dl] = await Promise.all([
  page.waitForEvent('download'),
  page.getByRole('button', { name: 'Экспорт YAML', exact: true }).click(),
]);
const yamlExport = fs.readFileSync(await dl.path(), 'utf8');
assert(yamlExport.includes('schema_version: 2'), 'export missing schema_version: 2');
console.log('L settings security toggle and YAML v2 export PASS');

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
await page.reload();
await builder.getByRole('heading', { name: 'Правило ACME browser token', exact: true }).waitFor();
assert.equal(await field('ID').inputValue(), ruleID);
await builder.locator('.chip-item', { hasText: 'acme_live_' }).waitFor();
assert.equal(await builder.locator('.examples-col').nth(0).locator('.example-row input').inputValue(), token);
console.log('L rule builder save and reload PASS');
await page.goto(urls.l + '#/rules?custom=1&q=' + ruleID);
await page.locator('main .r-table').getByText(ruleID).first().waitFor();
assert((await page.locator('main .r-table').innerText()).includes('ACME browser token'));
console.log('L custom rule in catalog PASS');
await page.screenshot({path:process.env.PORTAL_BROWSER_DIR + '/deep.png',fullPage:true});
await page.goto(urls.m);await page.locator('#console-key').fill('fixture-management-key');await page.getByRole('button',{name:'Войти',exact:true}).click({noWaitAfter:true});await page.waitForSelector('.brand');assert(!(await page.evaluate(()=>JSON.stringify({...localStorage,...sessionStorage}))).includes('fixture-management-key'));await page.reload();await page.waitForSelector('#console-key');console.log('M reload and storage PASS');
await page.goto(urls.mc);await page.waitForFunction(()=>document.querySelector('#status').textContent==='ready');let frame=page.frames().find(f=>f.url().startsWith(urls.s));assert(frame);await frame.waitForSelector('.brand');
await frame.waitForSelector('header.top.embedded');
assert.equal(await frame.getByRole('button',{name:'Выйти'}).count(),0);
console.log('S embedded header omits Выйти PASS');
await page.evaluate(async()=>{const r=await fetch('/v0/management/llm-guard/ticket/revoke',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer fixture-management-key'},body:JSON.stringify({schema:1,instance_id:'fixture',ticket_id:lastTicket.id})});if(!r.ok)throw Error('revoke '+r.status)});
await frame.evaluate(()=>location.hash='#/settings');await frame.waitForSelector('.login');console.log('S ticket cascade browser PASS');
assert.deepEqual(errors,[]);console.log('No JS errors PASS');
}finally{await browser.close()}
