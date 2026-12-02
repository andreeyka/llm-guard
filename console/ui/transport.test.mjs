import test from 'node:test'
import assert from 'node:assert/strict'
import { scopedSession } from './web/session.js'

const config = { schema: 1, instance_id: 'one', model: 'M', base_path: '/v0/management/llm-guard/', asset_base_path: '/portal/', mc_origins: ['https://mc.test'] }
globalThis.document = { querySelector: () => ({ content: JSON.stringify(config) }) }
globalThis.location = { origin: 'https://cpa.test' }
globalThis.window = globalThis
globalThis.parent = globalThis
globalThis.dispatchEvent = () => {}
const transportModule = await import('./web/transport.js')
const { login, forget, apiGet, apiMutate, ApiError, routes, setReveal, currentPolicyRevision } = transportModule

function fakeServer(handler) {
  const calls = []
  globalThis.fetch = async (url, init = {}) => {
    const u = new URL(url), path = u.pathname.slice(config.base_path.length)
    calls.push({ url: String(url), path, init, query: Object.fromEntries(u.searchParams), body: init.body ? JSON.parse(init.body) : undefined })
    const { status = 200, data } = handler(path, init, u) || {}
    return { ok: status < 400, status, json: async () => data }
  }
  return calls
}
const caps = { scopes: ['read', 'reveal', 'edit'], operations: ['policy.get', 'policy.mode_set', 'builder.preview'] }

test('legacy translation shim is gone: only the direct v2 client is exported', () => {
  assert.equal(transportModule.request, undefined)
  assert.equal(transportModule.present, undefined)
  for (const [op, r] of Object.entries(routes)) {
    assert(!r.path.startsWith('/') && !r.path.includes('api/v1'), op)
    assert(!['rule-source', 'rule-drafts', 'rule-promote', 'rule-packs/apply', 'mask-style', 'rule'].includes(r.path), op + ' is a legacy route')
  }
})

test('M key stays in header; GET carries schema and instance_id; policy mutations carry CAS and note', async () => {
  const calls = fakeServer(path => ({ data: path === 'capabilities' ? caps : path === 'policy' ? { revision: 42, policy: {} } : { revision: 43, policy: {} } }))
  await login('management-key')
  const policy = await apiGet('policy.get')
  assert.equal(policy.revision, 42)
  const get = calls.at(-1)
  assert.equal(get.path, 'policy'); assert.equal(get.query.schema, '1'); assert.equal(get.query.instance_id, 'one'); assert.equal(get.init.method, 'GET')
  assert.equal(currentPolicyRevision(), 42)
  await apiMutate('policy.mode_set', { mode: 'mask', mask_style: 'aliases', ttl_seconds: 900, reason: '  rollout  ' })
  const put = calls.at(-1)
  assert.equal(put.path, 'policy/mode'); assert.equal(put.init.method, 'PUT')
  assert.deepEqual(put.body, { mode: 'mask', mask_style: 'aliases', ttl_seconds: 900, expected_revision: 42, note: { label: '', reason: 'rollout' }, schema: 1, instance_id: 'one' })
  assert.equal(currentPolicyRevision(), 43)
  // Explicit expected_revision and query parameters pass through unchanged.
  await apiMutate('exceptions.delete', { id: 'x1', expected_revision: 7 }, { id: 'x1' })
  const del = calls.at(-1)
  assert.equal(del.init.method, 'DELETE'); assert.equal(del.query.id, 'x1'); assert.equal(del.body.expected_revision, 7); assert.equal(del.body.id, 'x1')
  for (const c of calls) { assert.equal(c.init.headers.Authorization, 'Bearer management-key'); assert.equal(c.init.credentials, 'omit'); assert(!c.url.includes('management-key')); assert(!c.init.body?.includes('management-key')) }
  forget()
})

test('evaluations send only their payload; reveal is attached only where the manifest allows it', async () => {
  const calls = fakeServer(path => ({ data: path === 'capabilities' ? caps : { valid: true, items: [] } }))
  await login('k')
  await apiMutate('builder.preview', { rule: { id: 'r' }, sample: 'абв', endpoint_id: '', path: '', key: '' })
  const body = calls.at(-1).body
  assert.equal(calls.at(-1).path, 'builder/preview'); assert.equal(calls.at(-1).init.method, 'POST')
  assert.equal(body.expected_revision, undefined); assert.equal(body.note, undefined); assert.equal(body.schema, 1)
  await apiGet('rules.health', { include_disabled: true, run_cost: undefined })
  assert.equal(calls.at(-1).path, 'rules/health'); assert.equal(calls.at(-1).query.include_disabled, 'true'); assert(!('run_cost' in calls.at(-1).query))
  assert(!('reveal' in calls.at(-1).query))
  setReveal(true)
  await apiGet('journal.flow', { flow: 'f1' })
  assert.equal(calls.at(-1).query.reveal, 'true'); assert.equal(calls.at(-1).query.flow, 'f1')
  await assert.rejects(() => apiGet('rule-drafts'), /Неизвестная операция/)
  await assert.rejects(() => apiGet('policy.mode_set'), /не является чтением/)
  forget()
})

test('errors are structured problems; 409 is a revision conflict', async () => {
  fakeServer((path, init) => path === 'capabilities' ? { data: caps }
    : path === 'policy/routes' ? { status: 409, data: { error: { code: 'conflict', message: 'policy revision conflict', retryable: false } } }
    : { status: 400, data: { error: { code: 'invalid', message: 'bad recipe', field: 'recipe.pattern', rule: 'r1', detail: 'missing )' } } })
  await login('k')
  const bad = await apiMutate('builder.save', { rule: {} }).catch(e => e)
  assert.equal(bad.constructor, ApiError); assert.equal(bad.status, 400)
  assert.equal(bad.code, 'invalid'); assert.equal(bad.field, 'recipe.pattern'); assert.equal(bad.rule, 'r1'); assert.equal(bad.detail, 'missing )')
  const conflict = await apiMutate('policy.routes_set', { routes: [] }).catch(e => e)
  assert.equal(conflict.conflict, true); assert.equal(conflict.message, 'policy revision conflict')
  forget()
})

test('status seeds the policy revision; byte spans render Cyrillic correctly', async () => {
  fakeServer(path => ({ data: path === 'capabilities' ? caps : { revision: 'catalog-r', policy_revision: 9, mode: 'mask' } }))
  await login('k')
  await apiGet('health.status')
  assert.equal(currentPolicyRevision(), 9)
  const { byteSlices, formatLeft, slug, opt } = await import('./web/lib.js')
  assert.deepEqual(byteSlices('абв', [{ start: 2, end: 4 }]).map(s => s.text), ['а', 'б', 'в'])
  assert.deepEqual(byteSlices('abc', [{ start: 0, end: 2 }, { start: 1, end: 3 }]).map(s => s.text), ['ab', 'c'])
  assert.equal(formatLeft(new Date(Date.parse('2026-01-01T00:15:00Z')).toISOString(), Date.parse('2026-01-01T00:00:00Z')), '15:00')
  assert.equal(slug('Ключ API ACME'), 'klyuch_api_acme')
  assert.deepEqual([opt('x').id, opt({ name: 'y' }).id, opt({ id: 'z', title: 'Z' }).label], ['x', 'y', 'Z'])
  forget()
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

test('M remembers key in localStorage only on opt-in and clears it on logout or 401', async () => {
  const previousDocument = globalThis.document
  const previousParent = globalThis.parent
  const store = new Map()
  const storage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  }
  Object.defineProperty(globalThis, 'localStorage', { value: storage, configurable: true, writable: true })
  try {
    globalThis.document = { querySelector: () => ({ content: JSON.stringify({ ...config, remember_login: true }) }) }
    let statusCode = 200
    globalThis.fetch = async () => ({
      ok: statusCode === 200,
      status: statusCode,
      json: async () => ({ scopes: ['read', 'reveal'], operations: [] }),
    })
    const m1 = await import('./web/transport.js?remember=1')
    assert.equal(m1.canRememberLogin, true)
    assert.equal(m1.defaultRememberLogin, true)

    // Without remember flag, nothing is persisted.
    await m1.login('ephemeral-key', undefined, false)
    assert.equal(store.size, 0)
    await m1.logout()

    // Failed login with remember=true never persists invalid credentials.
    statusCode = 401
    await assert.rejects(() => m1.login('wrong-key', undefined, true))
    assert.equal(store.size, 0)

    // Successful login with remember=true persists key and restores on reload.
    statusCode = 200
    await m1.login('saved-management-key', undefined, true)
    assert.equal(store.size, 1)
    assert([...store.values()].includes('saved-management-key'))

    const restoredCalls = []
    let finishRestore
    globalThis.fetch = (url, init = {}) => {
      restoredCalls.push({ url: String(url), init })
      return new Promise(resolve => {
        finishRestore = () => resolve({ ok: true, status: 200, json: async () => ({ scopes: ['read'], operations: [] }) })
      })
    }
    const m2 = await import('./web/transport.js?remember=2')
    assert.equal(m2.isRestoring(), true)
    assert.equal(m2.isAuthenticated(), false)
    finishRestore()
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(m2.isRestoring(), false)
    assert.equal(m2.isAuthenticated(), true)
    assert.equal(restoredCalls.length, 1)
    assert.equal(restoredCalls[0].init.headers.Authorization, 'Bearer saved-management-key')

    // A 401 during active session wipes localStorage immediately.
    globalThis.fetch = async () => ({ ok: false, status: 401, json: async () => null })
    await assert.rejects(() => m2.apiGet('health.status'))
    assert.equal(store.size, 0)
    assert.equal(m2.isAuthenticated(), false)

    // Stale key on startup 401 is wiped after a single capabilities check.
    store.set('llm-guard:key:M:one:/v0/management/llm-guard/', 'rotated-key')
    let staleChecks = 0
    globalThis.fetch = async () => { staleChecks++; return { ok: false, status: 401, json: async () => null } }
    const m3 = await import('./web/transport.js?remember=3')
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(staleChecks, 1)
    assert.equal(m3.isRestoring(), false)
    assert.equal(m3.isAuthenticated(), false)
    assert.equal(store.size, 0)

    // HTTPS L (cookie) and embedded S never enable localStorage key persistence.
    globalThis.document = { querySelector: () => ({ content: JSON.stringify({ ...config, model: 'L', base_path: '/api/', remember_login: true }) }) }
    globalThis.fetch = async () => ({ ok: false, status: 401, headers: new Headers(), json: async () => null })
    const lCookie = await import('./web/transport.js?remember=4')
    assert.equal(lCookie.canRememberLogin, false)
    assert.equal(lCookie.defaultRememberLogin, false)

    globalThis.parent = { postMessage: () => {} }
    globalThis.addEventListener = () => {}
    globalThis.document = { querySelector: () => ({ content: JSON.stringify({ ...config, model: 'S', base_path: '/api/', remember_login: true }) }) }
    const sPortal = await import('./web/transport.js?remember=5')
    assert.equal(sPortal.canRememberLogin, false)
    assert.equal(sPortal.defaultRememberLogin, false)
  } finally {
    delete globalThis.localStorage
    globalThis.document = previousDocument
    globalThis.parent = previousParent
  }
})
