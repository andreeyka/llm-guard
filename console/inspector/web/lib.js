// Shared helpers: routing, data loading and formatting.
import { html, useEffect, useState } from './vendor/preact-htm.js'

export { html }

// The transport that serves the console publishes its public bootstrap in
// <meta name="llm-guard-transport">: same-origin mount paths, never secrets.
// API URLs are built from its base_path; the console hardcodes no prefix, so
// the same files work under the proxy listener, CPA management or a scoped
// listener.
const transport = (() => {
  try {
    return JSON.parse(document.querySelector('meta[name="llm-guard-transport"]')?.content || 'null')
  } catch {
    return null
  }
})()

export function api(path) {
  if (typeof transport?.base_path !== 'string' || !transport.base_path.endsWith('/')) throw new Error('Транспорт консоли не передал base_path.')
  return transport.base_path + path
}

// Routes live in the hash: #/section/id/tab/detail?filters.
export function parseRoute() {
  const raw = location.hash.slice(1) || '/flows'
  const i = raw.indexOf('?')
  const path = i < 0 ? raw : raw.slice(0, i)
  let parts
  try { parts = path.split('/').filter(Boolean).map(decodeURIComponent) } catch { parts = [] }
  return { parts, query: new URLSearchParams(i < 0 ? '' : raw.slice(i + 1)) }
}

export function href(parts, query) {
  const q = query ? new URLSearchParams(query) : new URLSearchParams()
  for (const [k, v] of [...q]) if (!v) q.delete(k)
  const s = q.toString()
  return '#/' + parts.map(encodeURIComponent).join('/') + (s ? '?' + s : '')
}

export function useRoute() {
  const [route, setRoute] = useState(parseRoute)
  useEffect(() => {
    const update = () => setRoute(parseRoute())
    addEventListener('hashchange', update)
    return () => removeEventListener('hashchange', update)
  }, [])
  return route
}

export class HTTPError extends Error {
  constructor(status) {
    super(status === 404 ? 'Запись отсутствует или срок хранения истёк.' : status === 400 ? 'Неверный запрос.' : status === 401 ? 'Нужен ключ консоли.' : 'Журнал недоступен.')
    this.status = status
  }
}

// LOCKED fires when the console asks for its key; app.js shows the sign-in screen.
export const LOCKED = 'llm-guard:locked'

export async function getJSON(url, signal) {
  const res = await fetch(url, { signal, headers: { Accept: 'application/json' } })
  if (res.status === 401) dispatchEvent(new Event(LOCKED))
  if (!res.ok) throw new HTTPError(res.status)
  return res.json()
}

// sendJSON makes a change and resolves with the parsed reply. A failed reply
// rejects with an HTTPError whose .data holds the server's JSON, if any.
export async function sendJSON(method, url, body, signal) {
  const init = { method, signal, headers: { Accept: 'application/json' } }
  if (method !== 'GET') Object.assign(init.headers, actorHeaders())
  if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json'
    init.body = JSON.stringify(body)
  }
  const res = await fetch(url, init)
  if (res.status === 401) dispatchEvent(new Event(LOCKED))
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    const err = new HTTPError(res.status)
    err.data = data
    throw err
  }
  return data
}

// useFetch loads url (null skips) and reloads when url or tick changes.
export function useFetch(url, tick = 0) {
  const [state, setState] = useState({ key: null })
  const key = url + '#' + tick
  useEffect(() => {
    if (!url) return
    const ctl = new AbortController()
    getJSON(url, ctl.signal).then(
      data => ctl.signal.aborted || setState({ key, data }),
      error => ctl.signal.aborted || setState({ key, error: error.message }))
    return () => ctl.abort()
  }, [key])
  if (!url) return {}
  return state.key === key ? state : { loading: true, data: state.data }
}

export function stored(name, fallback) {
  try { return localStorage.getItem(name) ?? fallback } catch { return fallback }
}
export function store(name, value) {
  try { localStorage.setItem(name, value) } catch { /* private mode */ }
}

const actorKey = 'llm-guard:actor'
let unsavedActor = null
export function getActor() {
  return unsavedActor ?? stored(actorKey, null)
}
export function cleanActor(value) {
  // Go's unicode.IsPrint accepts letters, marks, numbers, punctuation, symbols and ASCII space.
  return [...value.trim().replace(/[^\p{L}\p{M}\p{N}\p{P}\p{S} ]/gu, '')].slice(0, 64).join('').trim()
}
export function setActor(value) {
  const actor = cleanActor(value)
  try {
    localStorage.setItem(actorKey, actor)
    unsavedActor = null
  } catch {
    unsavedActor = actor
  }
}
export function actorHeaders() {
  const actor = cleanActor(getActor() || '')
  if (!actor) return {}
  // Fetch headers use ByteString. Encode non-ASCII names, distinguishing literal percent signs.
  if (/[^\x20-\x7E]/.test(actor)) return { 'X-LLM-Guard-Actor': encodeURIComponent(actor), 'X-LLM-Guard-Actor-Encoding': 'percent' }
  return { 'X-LLM-Guard-Actor': actor }
}

export function ReasonField({ value, onChange, label = 'Причина' }) {
  return html`<label class="field audit-field"><span class="field-label">${label}</span>
    <input type="text" placeholder="Необязательно" value=${value} onInput=${e => {
      const input = e.currentTarget
      input.value = [...input.value].slice(0, 500).join('')
      onChange(input.value)
    }}/></label>`
}

const expiryFmt = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'short', timeStyle: 'short' })
const clockFmt = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit' })
export function formatExpiry(iso, short = false) {
  const d = new Date(iso)
  if (!short) return expiryFmt.format(d)
  return d.toDateString() === new Date().toDateString() ? clockFmt.format(d) : dateFmt.format(d)
}

const number = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 2 })
const units = ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ']

export function formatBytes(bytes, exact = false) {
  if (!Number.isFinite(bytes) || bytes < 0) return '—'
  let value = bytes, unit = 0
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++ }
  const label = number.format(value) + ' ' + units[unit]
  return exact && unit > 0 ? label + ' (' + number.format(bytes) + ' Б)' : label
}

export function formatDuration(ns) {
  if (!Number.isFinite(ns) || ns < 0) return '—'
  if (ns > 0 && ns < 1000) return '< 1 мкс'
  if (ns < 1e6) return number.format(ns / 1000) + ' мкс'
  if (ns < 1e9) return number.format(ns / 1e6) + ' мс'
  return number.format(ns / 1e9) + ' с'
}

export const formatCount = n => Number.isFinite(n) ? number.format(n) : '—'

export function elapsedMs(flow) {
  const ms = Date.parse(flow.finished) - Date.parse(flow.started)
  return Number.isFinite(ms) && ms >= 0 ? number.format(ms) + ' мс' : '—'
}

const timeFmt = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const dateFmt = new Intl.DateTimeFormat('ru-RU', { day: 'numeric', month: 'short' })
export function formatTime(iso) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime()) || d.getFullYear() < 2000) return { time: '—', date: '' }
  const today = new Date().toDateString() === d.toDateString()
  return { time: timeFmt.format(d), date: today ? 'сегодня' : dateFmt.format(d) }
}

const statuses = {
  clean: ['Проверено', 'ok'], observed: ['Совпадение', 'info'], masked: ['Замаскировано', 'accent'],
  redacted: ['Удалено', 'accent'], passed: ['Пропущено без проверки', 'muted'], blocked: ['Заблокировано', 'danger'],
}
export const statusLabel = s => statuses[s]?.[0] || s || '—'
export const statusTone = s => statuses[s]?.[1] || 'muted'

export function Status({ status, partial }) {
  return html`<span class="badge ${statusTone(status)}">${statusLabel(status)}</span>${partial && html` <span class="badge warn" title="Поток получен не полностью">Частично</span>`}`
}

// Placeholders such as [dlp:email:AbC123] are the visible result of masking.
const placeholder = '\\[dlp:[^\\]\\s]{1,80}\\]'

// Replacements lists what masking put into a body, as the journal recorded
// it: each replacement in what the proxy sent, and each alias it restored
// from what the provider returned. An enhanced alias reads like ordinary
// text, so only these records tell it apart.
export function replacements(flow, kind) {
  const direction = { sent_request: 'request', received_response: 'response' }[kind]
  return direction ? flow.hits.filter(h => h.direction === direction && !h.observed && h.replacement) : []
}

const escapeRegExp = s => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')

// A JSON encoder may write non-ASCII as \uXXXX, and formatting a body
// respells its numbers, so each replacement is also found in those spellings.
function spellings(value) {
  const out = new Set([value, value.replace(/[^\x00-\x7f]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'))])
  if (/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(value)) out.add(String(Number(value)))
  return out
}

const matchers = new Map()
// matcher finds placeholders and the given replacements as whole words.
function matcher(hits) {
  const key = hits.map(h => h.replacement).join('\u0000')
  let m = matchers.get(key)
  if (!m) {
    const named = new Map()
    for (const h of hits) for (const s of spellings(h.replacement)) if (!named.has(s)) named.set(s, h)
    const words = [...named.keys()].sort((a, b) => b.length - a.length).map(escapeRegExp)
    const source = words.length ? `${placeholder}|(?<![\\p{L}\\p{N}_])(?:${words.join('|')})(?![\\p{L}\\p{N}_])` : placeholder
    m = { re: new RegExp(source, 'gu'), named }
    if (matchers.size > 32) matchers.clear()
    matchers.set(key, m)
  }
  return m
}

// Masked shows a text with every replacement marked: placeholders always, and
// the recorded replacements of its flow, which include enhanced aliases.
export function Masked({ text, hits = [] }) {
  if (!text) return null
  const { re, named } = matcher(hits)
  const out = []
  let last = 0
  for (const m of text.matchAll(re)) {
    if (m.index > last) out.push(text.slice(last, m.index))
    const hit = named.get(m[0])
    out.push(html`<span class="ph" title=${hit ? `${hit.rule_id} · ${hit.type}` : null}>${m[0]}</span>`)
    last = m.index + m[0].length
  }
  if (last === 0) return text
  out.push(text.slice(last))
  return out
}

export function Notice({ children, tone = 'muted', role = 'status' }) {
  return html`<p class="notice ${tone}" role=${role}>${children}</p>`
}

export function Loading() {
  return html`<p class="notice muted loading" role="status" aria-live="polite">Загрузка…</p>`
}
