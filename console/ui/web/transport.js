// Portal API v2 client. This module owns the session bootstrap (Model L
// cookie/CSRF, Model M bearer key, Model S ticket exchange) and one direct
// client over the manifest routes: no payload remapping, no legacy paths.
import { scopedSession } from './session.js'

export const LOCKED = 'llm-guard:locked'
export const UNLOCKED = 'llm-guard:unlocked'
export const REVISION = 'llm-guard:revision'
export const transport = JSON.parse(document.querySelector('meta[name="llm-guard-transport"]').content)
const meta = { schema: 1, instance_id: transport.instance_id }
let csrf = '', token = '', capabilities = null, sessionID = '', authRevision = 0, restoring = false
let policyRevision = 0, effectiveRevision = '', actorLabel = () => ''
export const model = transport.model === 'S' && parent === window ? 'L' : transport.model
const cookieLogin = model === 'L' && new URL(location.origin).protocol === 'https:'
export const canRememberLogin = !cookieLogin && model !== 'S'
export const defaultRememberLogin = canRememberLogin && !!transport.remember_login
export const isRestoring = () => restoring
const keyStoreName = `llm-guard:key:${model}:${transport.instance_id || ''}:${transport.base_path || ''}`
function keyStorage() {
  try {
    const desc = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
    if (desc && 'get' in desc && typeof process !== 'undefined' && process.versions?.node) return null
    return globalThis.localStorage || null
  } catch { return null }
}
function readStoredKey() {
  if (!canRememberLogin) return ''
  try { return keyStorage()?.getItem(keyStoreName) || '' } catch { return '' }
}
function writeStoredKey(value) {
  try {
    const s = keyStorage()
    if (!s) return
    if (value && canRememberLogin) s.setItem(keyStoreName, value)
    else s.removeItem(keyStoreName)
  } catch { /* private mode */ }
}
export const scopes = () => capabilities?.scopes || []
export const can = op => capabilities?.operations?.includes(op) || false
export const isAuthenticated = () => !!capabilities && (model === 'L' || !!token)
export let reveal = false
export function setReveal(value) { reveal = value && scopes().includes('reveal'); dispatchEvent(new Event(UNLOCKED)) }
// setActorLabel installs the source of note.label (the optional signature).
export function setActorLabel(fn) { actorLabel = fn }
export const currentPolicyRevision = () => policyRevision
export function forget() { writeStoredKey(''); restoring = false; csrf = ''; token = ''; sessionID = ''; capabilities = null; reveal = false; policyRevision = 0; effectiveRevision = ''; authRevision++; dispatchEvent(new Event(LOCKED)) }

// ApiError is a structured Portal problem: code, message and the locators
// (field, rule, detail) the server attaches to validation failures.
export class ApiError extends Error {
  constructor(status, data) {
    const p = data?.error || {}
    super(p.message || (status === 401 ? 'Нужен ключ консоли.' : status === 409 ? 'Политика изменилась: обновите страницу и повторите.' : 'Запрос отклонён.'))
    this.status = status; this.data = data; this.code = p.code || ''; this.field = p.field || ''; this.rule = p.rule || ''; this.detail = p.detail || ''; this.retryable = !!p.retryable
  }
  get conflict() { return this.status === 409 }
}
export { ApiError as HTTPError }

// Route kinds: 'read' is a GET; 'query' is a POST evaluation without CAS;
// 'policy' mutates the PolicyStore with an integer expected_revision; 'journal'
// mutates journal state with the string effective revision.
const R = (method, path, kind, extra = {}) => ({ method, path, kind, ...extra })
export const routes = {
  'health.status': R('GET', 'status', 'read'),
  'capabilities.get': R('GET', 'capabilities', 'read'),
  'alerts.list': R('GET', 'alerts', 'read'),
  'journal.stats': R('GET', 'stats', 'read'),
  'journal.facets': R('GET', 'facets', 'read'),
  'journal.flows': R('GET', 'flows', 'read'),
  'journal.flow': R('GET', 'flow', 'read', { reveal: true }),
  'journal.body': R('GET', 'flow-body', 'read', { reveal: true }),
  'journal.conversation': R('GET', 'flow-conversation', 'read', { reveal: true }),
  'journal.hits': R('GET', 'rule-hits', 'read', { reveal: true }),
  'journal.rule_version': R('GET', 'rule-version', 'read'),
  'journal.snippet': R('GET', 'hit-snippet', 'read', { reveal: true }),
  'analytics.rule': R('GET', 'rule-analytics', 'read', { reveal: true }),
  'analytics.report': R('GET', 'rule-report', 'read'),
  'analytics.costs': R('GET', 'rule-costs', 'read'),
  'verdicts.list': R('GET', 'rule-verdicts', 'read'),
  'verdicts.set': R('PUT', 'rule-verdicts', 'journal'),
  'ticket.revoke': R('POST', 'ticket/revoke', 'query'),

  'policy.get': R('GET', 'policy', 'read'),
  'policy.mode_set': R('PUT', 'policy/mode', 'policy'),
  'policy.security_set': R('PUT', 'policy/security', 'policy'),
  'policy.profile_activate': R('PUT', 'policy/profile', 'policy'),
  'policy.profile_save': R('POST', 'policy/profiles', 'policy'),
  'policy.profile_delete': R('DELETE', 'policy/profiles', 'policy'),
  'policy.routes_set': R('PUT', 'policy/routes', 'policy'),
  'policy.revisions': R('GET', 'policy/revisions', 'read'),
  'policy.revision_diff': R('GET', 'policy/revisions/diff', 'read'),
  'policy.rollback': R('POST', 'policy/rollback', 'policy'),
  'policy.export': R('GET', 'policy/export', 'read'),
  'policy.import': R('POST', 'policy/import', 'policy'),

  'rulesets.list': R('GET', 'rulesets', 'read'),
  'rulesets.upsert': R('POST', 'rulesets', 'policy'),
  'rulesets.delete': R('DELETE', 'rulesets', 'policy'),
  'rulesets.check': R('POST', 'rulesets/check', 'query'),
  'rulesets.preview': R('POST', 'rulesets/preview', 'query'),
  'rulesets.apply': R('POST', 'rulesets/apply', 'policy'),
  'rulesets.rollback': R('POST', 'rulesets/rollback', 'policy'),
  'rulesets.manifest': R('POST', 'rulesets/manifest', 'query'),

  'rules.catalog': R('GET', 'rules', 'read'),
  'rules.group_action': R('PUT', 'rules/group-action', 'policy'),
  'rules.action': R('PUT', 'rules/action', 'policy'),
  'rules.group_mask': R('PUT', 'rules/group-mask', 'policy'),
  'rules.mask': R('PUT', 'rules/mask', 'policy'),
  'rules.detail': R('GET', 'rule-detail', 'read'),
  'rules.playground': R('POST', 'playground', 'query'),
  'rules.health': R('GET', 'rules/health', 'read'),

  'builder.meta': R('GET', 'builder/meta', 'read'),
  'builder.list': R('GET', 'custom-rules', 'read'),
  'builder.get': R('GET', 'custom-rule', 'read'),
  'builder.preview': R('POST', 'builder/preview', 'query'),
  'builder.backtest': R('POST', 'builder/backtest', 'query'),
  'builder.save': R('PUT', 'custom-rule', 'policy'),
  'builder.delete': R('DELETE', 'custom-rule', 'policy'),

  'exceptions.list': R('GET', 'exceptions', 'read'),
  'exceptions.save': R('POST', 'exceptions', 'policy'),
  'exceptions.delete': R('DELETE', 'exceptions', 'policy'),
}

// track remembers the revisions that later mutations compare against.
function track(op, data) {
  if (!data || typeof data !== 'object') return
  let next = policyRevision
  if (op === 'health.status') {
    if (typeof data.revision === 'string') effectiveRevision = data.revision
    const pr = Number(data.policy_revision)
    if (data.policy_revision != null && data.policy_revision !== '' && Number.isInteger(pr)) next = pr
  } else if (op === 'policy.revisions' && Number.isInteger(data.current_revision)) next = data.current_revision
  else if (Number.isInteger(data.revision) && routes[op]?.kind !== 'journal') next = data.revision
  if (next !== policyRevision && next >= policyRevision) { policyRevision = next; dispatchEvent(new Event(REVISION)) }
}

async function wire(path, method = 'GET', query = {}, body, signal, credential = token) {
  const url = new URL(transport.base_path + path, location.origin)
  if (url.origin !== location.origin) throw new Error('Неверный адрес API.')
  for (const [k, values] of Object.entries(query || {})) for (const v of Array.isArray(values) ? values : [values]) if (v !== undefined && v !== null && v !== '') url.searchParams.append(k, String(v))
  if (method === 'GET') for (const [k, v] of Object.entries(meta)) url.searchParams.set(k, String(v))
  const headers = { Accept: 'application/json' }
  if (model === 'L' && csrf && method !== 'GET') headers['X-CSRF-Token'] = csrf
  if (credential) headers.Authorization = 'Bearer ' + credential
  const init = { method, headers, signal, cache: 'no-store', credentials: model === 'L' ? 'same-origin' : 'omit' }
  if (method !== 'GET') { headers['Content-Type'] = 'application/json'; init.body = JSON.stringify({ ...body, ...meta }) }
  const epoch = authRevision
  const response = await fetch(url, init)
  const data = await response.json().catch(() => null)
  if (epoch !== authRevision) throw new Error('Сессия изменилась.')
  if (!response.ok) { if (response.status === 401 && credential === token) forget(); throw new ApiError(response.status, data) }
  return data
}

function route(op) {
  const r = routes[op]
  if (!r) throw new Error('Неизвестная операция API: ' + op)
  return r
}

// apiGet calls a read route; schema and instance_id are always attached.
export async function apiGet(op, params = {}, signal) {
  const r = route(op)
  if (r.method !== 'GET') throw new Error(op + ' не является чтением.')
  const query = { ...params }
  if (r.reveal) query.reveal = reveal
  const data = await wire(r.path, 'GET', query, undefined, signal)
  track(op, data)
  return data
}

// apiMutate calls a POST/PUT/DELETE route. Policy mutations get the last known
// integer expected_revision and note {label, reason}; `reason` in body moves
// into the note. Query-only evaluations (preview, check) are sent as given.
export async function apiMutate(op, body = {}, query = {}, signal) {
  const r = route(op)
  if (r.method === 'GET') throw new Error(op + ' не является изменением.')
  const { reason, ...rest } = body || {}
  const b = { ...rest }
  if (r.kind === 'policy' || r.kind === 'journal') {
    b.note = rest.note || { label: actorLabel() || '', reason: (reason || '').trim() }
    if (b.expected_revision === undefined) b.expected_revision = r.kind === 'policy' ? policyRevision : effectiveRevision
  }
  const data = await wire(r.path, r.method, query, b, signal)
  track(op, data)
  return data
}

export async function login(credential, principal, remember = false) {
  if (cookieLogin) {
    const res = await fetch(transport.base_path + 'session', { method: 'POST', credentials: 'same-origin', cache: 'no-store', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: credential }) })
    if (!res.ok) throw new ApiError(res.status)
    csrf = res.headers.get('X-CSRF-Token') || ''
    credential = ''
  }
  const caps = await wire('capabilities', 'GET', {}, undefined, undefined, credential)
  restoring = false
  token = credential; capabilities = caps; sessionID = principal?.session_id || ''; authRevision++
  if (canRememberLogin) writeStoredKey(remember ? credential : '')
  dispatchEvent(new Event(UNLOCKED))
}
export async function logout() {
  try {
    if (sessionID) await wire('ticket/revoke', 'POST', {}, { session_id: sessionID })
    else if (model === 'L') await fetch(transport.base_path + 'session', { method: 'DELETE', credentials: 'same-origin', headers: csrf ? { 'X-CSRF-Token': csrf } : {} })
  } finally { forget() }
}
if (cookieLogin) {
  const epoch = authRevision
  fetch(transport.base_path + 'session', { credentials: 'same-origin', cache: 'no-store' }).then(async res => {
    if (!res.ok || epoch !== authRevision) return
    const proof = res.headers.get('X-CSRF-Token') || ''
    const caps = await wire('capabilities')
    if (epoch !== authRevision) return
    csrf = proof; capabilities = caps
    dispatchEvent(new Event(UNLOCKED))
  }).catch(() => {})
}
const rememberedKey = readStoredKey()
if (rememberedKey) {
  const epoch = authRevision
  restoring = true
  wire('capabilities', 'GET', {}, undefined, undefined, rememberedKey).then(caps => {
    if (epoch !== authRevision) return
    restoring = false
    token = rememberedKey; capabilities = caps; authRevision++
    dispatchEvent(new Event(UNLOCKED))
  }).catch(err => {
    if (epoch !== authRevision) return
    if (err?.status === 401 || err?.status === 403) writeStoredKey('')
    restoring = false
    dispatchEvent(new Event(LOCKED))
  })
}
if (model === 'S') {
  const stop = scopedSession(transport, login, () => dispatchEvent(new Event(LOCKED)))
  addEventListener('pagehide', () => { stop(); forget() }, { once: true })
}
