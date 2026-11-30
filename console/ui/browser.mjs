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
for(const route of ['rules','rule-editor/email','rule-packs','exceptions','rule-report','stats']){await page.goto(urls.l+'#/'+route);await page.waitForTimeout(600);const content = await page.locator('main').innerText(); assert(!content.includes('rule already exists'), content); console.log(route,content.slice(0,300));}
await page.goto(urls.l + "#/rule-editor/email");
await page.getByPlaceholder("Ключ API ACME").fill("Portal browser edit");
await page.getByRole("button", {name:"Сохранить и применить", exact:true}).click();
await page.waitForURL(/saved=email/);
await page.goto(urls.l + "#/rule-editor/email");
await page.waitForFunction(() => document.querySelector('input[placeholder="Ключ API ACME"]')?.value === "Portal browser edit");
console.log("L existing rule save and reload PASS");
await page.screenshot({path:process.env.PORTAL_BROWSER_DIR + '/deep.png',fullPage:true});
await page.goto(urls.m);await page.locator('#console-key').fill('fixture-management-key');await page.getByRole('button',{name:'Войти',exact:true}).click({noWaitAfter:true});await page.waitForSelector('.brand');assert(!(await page.evaluate(()=>JSON.stringify({...localStorage,...sessionStorage}))).includes('fixture-management-key'));await page.reload();await page.waitForSelector('#console-key');console.log('M reload and storage PASS');
await page.goto(urls.mc);await page.waitForFunction(()=>document.querySelector('#status').textContent==='ready');let frame=page.frames().find(f=>f.url().startsWith(urls.s));assert(frame);await frame.waitForSelector('.brand');
await page.evaluate(async()=>{const r=await fetch('/v0/management/llm-guard/ticket/revoke',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer fixture-management-key'},body:JSON.stringify({schema:1,instance_id:'fixture',ticket_id:lastTicket.id})});if(!r.ok)throw Error('revoke '+r.status)});
await frame.evaluate(()=>location.hash='#/stats');await frame.waitForSelector('.login');console.log('S ticket cascade browser PASS');
assert.deepEqual(errors,[]);console.log('No JS errors PASS');
}finally{await browser.close()}
