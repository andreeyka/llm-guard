// S3 wire adapter. Components keep their presentation models; all network
// calls use exact manifest routes, versioned DTOs and server authorization.
import { scopedSession } from './session.js'

export const LOCKED = 'llm-guard:locked'
export const UNLOCKED = 'llm-guard:unlocked'
export const transport = JSON.parse(document.querySelector('meta[name="llm-guard-transport"]').content)
const meta = { schema: 1, instance_id: transport.instance_id }
let csrf = '', token = '', capabilities = null, sessionID = '', revision = '', authRevision = 0, restoring = false
const sources = new Map(), revisions = new Map()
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
export function forget() { writeStoredKey(''); restoring = false; csrf = ''; token = ''; sessionID = ''; capabilities = null; reveal = false; revision = ''; sources.clear(); revisions.clear(); authRevision++; dispatchEvent(new Event(LOCKED)) }
export class HTTPError extends Error {
  constructor(status, data) { super(data?.error?.message || (status === 401 ? 'Нужен ключ консоли.' : 'Запрос отклонён.')); this.status = status; this.data = data }
}

async function wire(path, method = 'GET', query = {}, body, signal, credential = token) {
  const url = new URL(transport.base_path + path, location.origin)
  if (url.origin !== location.origin) throw new Error('Неверный адрес API.')
  for (const [k, values] of Object.entries(query)) for (const v of Array.isArray(values) ? values : [values]) if (v !== undefined && v !== '') url.searchParams.append(k, String(v))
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
  if (!response.ok) { if (response.status === 401 && credential === token) forget(); throw new HTTPError(response.status, data) }
  return data
}

export async function login(credential, principal, remember = false) {
  if (cookieLogin) {
    const res = await fetch(transport.base_path + 'session', { method: 'POST', credentials: 'same-origin', cache: 'no-store', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: credential }) })
    if (!res.ok) throw new HTTPError(res.status)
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

const summary = f => ({ ...f, request_processing_ns: f.timing?.processing_ns, observe_skipped: !!f.coverage?.observe_skipped })
const hit = h => ({ ...h, value: h.fingerprint, start: h.input?.start, end: h.input?.end, output_start: h.output?.start, output_end: h.output?.end, decoded_start: h.decoded?.start, decoded_end: h.decoded?.end })
const matched = (f, sample) => ({ ...f, text: new TextDecoder().decode(new TextEncoder().encode(sample).slice(f.span.start, f.span.end)), by: f.covered_by })

export function present(path, data, input = {}, caps = capabilities) {
  if (path === 'rule-schema') {
    const out = { ...data, types: data.entity_types, specificity: data.specificities }
    for (const key of ['categories', 'actions', 'types', 'boundaries', 'specificity', 'flags', 'keyword_boundaries', 'checks', 'structures', 'macros']) out[key] = (out[key] || []).map(e => ({ ...e, id: e.name }))
    return out
  }
  if (path === 'status') return { ...data, ...data.capture, console_auth: true, rule_control: caps?.operations?.includes('rules.save'), rule_promote: caps?.operations?.includes('rules.promote_commit'), store_originals: data.capture?.store_originals && caps?.scopes?.includes('reveal') }
  if (path === 'flows') return { ...data, items: data.items.map(summary) }
  if (path === 'flow') return { ...summary(data), bodies: Object.fromEntries((data.captures || []).map(c => [c.kind, c])), hits: (data.hits || []).map(hit), shadowed: (data.shadowed || []).map(s => ({ ...s, by: s.covered_by })) }
  if (path === 'flow-body') return data.body
  if (path === 'flow-conversation') return { ...data, messages: data.items }
  if (path === 'rule-hits') return { ...data, items: data.items.map(hit) }
  if (path === 'rules') return data.rules.map(r => ({ ...r, configured: r.configured !== r.action ? r.configured : '' }))
  if (path === 'rule-source' || path === 'rule-version') return { ...data, id: data.rule, builtin: data.source === 'builtin', source: data.yaml }
  if (path === 'hit-snippet') return { ...data, value: data.fingerprint }
  if (path === 'rule-verdicts') return (data.items || []).map(v => ({ ...v, value: v.fingerprint }))
  if (path === 'exceptions') return (data.items || []).map(e => ({ ...JSON.parse(e.yaml), console: e.source === 'console', yaml: e.yaml }))
  if (path === 'rule-history') return { ...data, items: data.items.map(e => ({ ...e, seq: e.sequence, at: e.audit.at, actor: e.audit.note?.label, reason: e.audit.note?.reason })) }
  if (path === 'rule-analytics') return { ...data, top: (data.top || []).map(v => ({ ...v, value: v.fingerprint })) }
  if (path === 'rule-packs/preview') return { ...data, changes: data.changes.map(c => ({ ...c, before_action: c.before, after_action: c.after })) }
  if (path === 'rule-drafts') {
    const sample = input.sample || '', bytes = new TextEncoder().encode(sample), decoder = new TextDecoder(), segments = []
    let pos = 0
    for (const f of [...(data.candidate.findings || [])].filter(f => !f.observed).sort((a, b) => a.span.start - b.span.start)) {
      if (f.span.start < pos) continue
      if (f.span.start > pos) segments.push({ text: decoder.decode(bytes.slice(pos, f.span.start)) })
      segments.push({ ...f, text: decoder.decode(bytes.slice(f.span.start, f.span.end)) }); pos = f.span.end
    }
    if (pos < bytes.length) segments.push({ text: decoder.decode(bytes.slice(pos)) })
    return { ...data, captures: data.validation.captures, error: data.validation.problems?.[0], segments, shadowed: (data.shadowed || []).map(f => matched(f, sample)), lost: (data.lost || []).map(f => matched(f, sample)), observed: (data.candidate.findings || []).filter(f => f.observed).map(f => matched(f, sample)) }
  }
  if (path === 'rule-drafts/backtest') return { ...data, rule: data.deltas.find(d => d.rule === input.replaces) || data.deltas[0] || { before: 0, after: 0, observed: 0 }, others: data.deltas.filter(d => d.rule !== input.replaces) }
  if (path === 'rule-status') return { ...data, error: data.error && { ...data.error, kind: data.error.code } }
  return data
}

export async function request(method, address, input, signal, label = '') {
  const url = new URL(address, location.origin), path = url.pathname.slice(transport.base_path.length)
  if (url.origin !== location.origin || !url.pathname.startsWith(transport.base_path)) throw new Error('Неверный путь API.')
  const query = {}; for (const key of new Set(url.searchParams.keys())) { const values = url.searchParams.getAll(key); query[key] = values.length === 1 ? values[0] : values }
  if (['flow', 'flow-body', 'flow-conversation', 'rule-hits', 'rule-analytics', 'hit-snippet'].includes(path)) query.reveal = reveal
  if (path === 'rule-history' && query.before) { query.cursor = query.before; delete query.before }
  if (path === 'rule-promote' && query.id) { query.rules = query.id; delete query.id }
  const b = { ...(input || {}) }, rule = query.rule
  if (method !== 'GET') {
    const mutation = !['rule-drafts', 'rule-drafts/backtest', 'rule-validate', 'rule-examples', 'rule-packs/preview', 'mask-style'].includes(path)
    if (mutation) { b.expected_revision = input?.expected_revision || sources.get(rule)?.revision || revisions.get(({ 'rule-actions': 'rules', 'rule-reload': 'rule-status', 'rule-packs/apply': 'rule-packs/preview', 'rule-packs/rollback': 'rule-packs/preview' })[path] || path) || revision; b.note = { reason: b.reason || '', label }; delete b.reason }
    if (path === 'rule') { b.expected_version = b.version || (b.create ? '' : sources.get(rule)?.version || ''); delete b.version }
    if (path === 'rule-actions') { b.rules = b.ids; delete b.ids }
    if (path === 'rule-action' || path === 'rule-actions') {
      const duration = /^(\d+)(m|h|d)$/.exec(b.for || '')
      if (b.for && !duration) throw new Error('Неверный срок переключения.')
      b.ttl_seconds = b.ttl_seconds || (duration ? Number(duration[1]) * ({ m: 60, h: 3600, d: 86400 })[duration[2]] : 0)
      delete b.for
    }
    if (path === 'rule-verdicts') { const v = { rule, fingerprint: b.value, verdict: b.verdict, flow_id: b.flow, hit_id: b.hit }; for (const k of ['value', 'verdict', 'flow', 'hit']) delete b[k]; b.verdict = v }
    if (path === 'exceptions') b.exception = { yaml: b.exception.yaml || JSON.stringify(b.exception) }
    if (path === 'rule-promote') { b.rules = b.ids || []; b.digest = b.preview; delete b.ids; delete b.preview }
    if (['rule-drafts', 'rule-drafts/backtest', 'rule-validate', 'rule-examples'].includes(path)) b.revision = sources.get(b.replaces)?.revision || revision
    if (path === 'rule-drafts/backtest') { b.limits = { max_flows: b.flows }; b.query = { ...meta, limit: b.flows }; delete b.flows }
  }
  const data = await wire(path, method, query, b, signal)
  if (data.revision) { revision = data.revision; revisions.set(path, data.revision) }
  if (path === 'rule-source') sources.set(rule, { revision: data.revision, version: data.version })
  if (path === 'rules') for (const r of data.rules) sources.set(r.id, { revision: data.revision, version: r.version })
  if (path === 'status' && !capabilities) capabilities = await wire('capabilities')
  if (method !== 'GET' && data.audit_id) { if (rule) sources.delete(rule); return data }
  return present(path, data, input, capabilities)
}
