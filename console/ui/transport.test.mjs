import test from 'node:test'
import assert from 'node:assert/strict'
import { scopedSession } from './web/session.js'

const config = { schema: 1, instance_id: 'one', model: 'M', base_path: '/v0/management/llm-guard/', asset_base_path: '/portal/', mc_origins: ['https://mc.test'] }
globalThis.document = { querySelector: () => ({ content: JSON.stringify(config) }) }
globalThis.location = { origin: 'https://cpa.test' }
globalThis.window = globalThis
globalThis.parent = globalThis
globalThis.dispatchEvent = () => {}
const { login, request, present, forget } = await import('./web/transport.js')

test('M key stays in header, exact query routes preserve strings and mutation preconditions', async () => {
  const calls = []
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init })
    const path = new URL(url).pathname.split('/').at(-1)
    const data = path === 'capabilities' ? { scopes: ['read', 'reveal', 'edit'], operations: ['rules.save'] } : path === 'rule-source' ? { revision: 'r1', version: 'v1', yaml: 'pattern: <&>', model: {} } : { revision: 'r2', audit_id: 'audit' }
    return { ok: true, status: 200, json: async () => data }
  }
  await login('management-key')
  const view = await request('GET', '/v0/management/llm-guard/rule-source?rule=mail')
  assert.equal(view.source, 'pattern: <&>')
  await request('PUT', '/v0/management/llm-guard/rule?rule=mail', { source: 'pattern: <&>', reason: 'why' }, undefined, 'actor')
  const call = calls.at(-1), body = JSON.parse(call.init.body)
  assert.equal(new URL(call.url).pathname, '/v0/management/llm-guard/rule')
  assert.equal(body.expected_revision, 'r1'); assert.equal(body.expected_version, 'v1')
  assert.deepEqual(body.note, { reason: 'why', label: 'actor' })
  assert.equal(body.schema, 1); assert.equal(body.instance_id, 'one')
  for (const c of calls) { assert.equal(c.init.headers.Authorization, 'Bearer management-key'); assert.equal(c.init.credentials, 'omit'); assert(!c.url.includes('management-key')); assert(!c.init.body?.includes('management-key')) }
  forget()
})

test('view adapter does not invent originals; byte spans render Cyrillic correctly', () => {
  const flow = present('flow', { hits: [{ input: null, original: undefined }], captures: [{ kind: 'original_request', available: false, omission_reason: 'reveal_required' }] })
  assert.equal(flow.bodies.original_request.available, false)
  assert.equal(flow.hits[0].original, undefined)
  const data = present('rule-drafts', { validation: { captures: [] }, candidate: { findings: [{ rule: 'x', span: { start: 2, end: 4 } }] } }, { sample: 'абв' })
  assert.deepEqual(data.segments.map(s => s.text), ['а', 'б', 'в'])
})

test('S checks source/origin/nonce, exchanges once, renews and never exposes proof in status', async () => {
  let receive, accepted = 0, requests = 0
  const sent = [], parent = { postMessage: (data, origin) => sent.push({ data, origin }) }
  const env = { parent, location: { origin: 'https://listener.test' }, crypto: globalThis.crypto, addEventListener: (_, f) => { receive = f }, removeEventListener: () => {}, fetch: async (_, init) => { requests++; assert.equal(init.credentials, 'omit'); return { ok: true, json: async () => ({ schema: 1, instance_id: 'one', session: 's'.repeat(43), principal: { model: 'S', instance_id: 'one' } }) } } }
  const stop = scopedSession({ ...config, base_path: '/api/' }, () => accepted++, () => {}, env)
  const nonce = sent[0].data.nonce
  const ticket = { type: 'llmguard.console.ticket', schema: 1, instance_id: 'one', ticket: 't'.repeat(43), binding: { audience: 'llm-guard-console', instance_id: 'one', origin: env.location.origin, nonce } }
  await receive({ source: {}, origin: config.mc_origins[0], data: ticket })
  await receive({ source: parent, origin: 'https://evil.test', data: ticket })
  assert.equal(requests, 0)
  await receive({ source: parent, origin: config.mc_origins[0], data: ticket })
  await receive({ source: parent, origin: config.mc_origins[0], data: ticket })
  assert.equal(requests, 1); assert.equal(accepted, 1)
  await receive({ source: parent, origin: config.mc_origins[0], data: { ...ticket, binding: { ...ticket.binding, nonce: 'n'.repeat(43) } } })
  assert.equal(accepted, 2)
  for (const m of sent) { assert.equal(m.origin, config.mc_origins[0]); assert(!JSON.stringify(m.data).includes('t'.repeat(43))); assert(!JSON.stringify(m.data).includes('s'.repeat(43))) }
  stop()
})

test('catalog marks only effective action overrides', () => {
 const rows=present('rules',{rules:[{action:'enforce',configured:'enforce'},{action:'observe',configured:'enforce'}]})
 assert.equal(rows[0].configured,''); assert.equal(rows[1].configured,'enforce')
})

test('existing rule source retains the editor identity', () => {
 const info = present('rule-source', { rule: 'email', source: 'builtin', yaml: 'id: email', model: {id: 'email'} })
 assert.equal(info.id, 'email')
 assert.equal(info.builtin, true)
})

test('L logout sends the CSRF proof from login and cookie restore', async () => {
  const previousDocument = globalThis.document
  try {
    for (const restore of [false, true]) {
      const proof = restore ? 'restored-proof' : 'login-proof', calls = []
      globalThis.document = { querySelector: () => ({ content: JSON.stringify({ ...config, model: 'L', base_path: '/api/' }) }) }
      globalThis.fetch = async (url, init = {}) => {
        calls.push({ url: String(url), init })
        const isSession = String(url).endsWith('/session')
        return { ok: !isSession || init.method === 'POST' || init.method === 'DELETE' || restore,
          status: 204, headers: new Headers({ 'X-CSRF-Token': proof }),
          json: async () => ({ scopes: ['read'], operations: [] }) }
      }
      const local = await import('./web/transport.js?logout=' + restore)
      await new Promise(resolve => setImmediate(resolve))
      if (!restore) await local.login('local-key')
      assert(local.isAuthenticated())
      await local.logout()
      const call = calls.at(-1)
      assert.equal(call.init.method, 'DELETE')
      assert.equal(call.init.credentials, 'same-origin')
      assert.equal(call.init.headers?.['X-CSRF-Token'], proof)
      assert.equal(local.isAuthenticated(), false)
    }
  } finally { globalThis.document = previousDocument }
})
