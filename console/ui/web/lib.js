// Shared helpers: routing, data loading, formatting and small UI primitives.
import { html, useEffect, useRef, useState } from './vendor/preact-htm.js'

import { apiGet, apiMutate, setActorLabel, ApiError, HTTPError, LOCKED, can } from './transport.js'
export { html, apiGet, apiMutate, ApiError, HTTPError, LOCKED, can }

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

// useApi loads a read operation (null op skips) and reloads when the op,
// its params or tick change.
export function useApi(op, params = {}, tick = 0) {
  const [state, setState] = useState({ key: null })
  const key = op ? op + '?' + JSON.stringify(params) + '#' + tick : null
  useEffect(() => {
    if (!op) return
    const ctl = new AbortController()
    apiGet(op, params, ctl.signal).then(
      data => ctl.signal.aborted || setState({ key, data }),
      error => ctl.signal.aborted || setState({ key, error: error.message, problem: error }))
    return () => ctl.abort()
  }, [key])
  if (!op) return {}
  return state.key === key ? state : { loading: true, data: state.data }
}

// useMutation wraps apiMutate with busy/error state for a form.
export function useMutation() {
  const [state, setState] = useState({ busy: false, error: null })
  const run = async (op, body, query) => {
    setState({ busy: true, error: null })
    try {
      const data = await apiMutate(op, body, query)
      setState({ busy: false, error: null })
      return data
    } catch (e) {
      setState({ busy: false, error: e })
      throw e
    }
  }
  return { ...state, run, clear: () => setState({ busy: false, error: null }) }
}

export function useDebounced(value, ms = 300) {
  const [v, setV] = useState(value)
  useEffect(() => { const t = setTimeout(() => setV(value), ms); return () => clearTimeout(t) }, [value, ms])
  return v
}

// useNow ticks every period so countdowns stay live.
export function useNow(period = 1000, active = true) {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    if (!active) return
    const t = setInterval(() => setNow(Date.now()), period)
    return () => clearInterval(t)
  }, [period, active])
  return now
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
setActorLabel(() => cleanActor(getActor() || ''))

// --- Formatting -----------------------------------------------------------------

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
const stampFmt = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'short', timeStyle: 'short' })
export function formatTime(iso) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime()) || d.getFullYear() < 2000) return { time: '—', date: '' }
  const today = new Date().toDateString() === d.toDateString()
  return { time: timeFmt.format(d), date: today ? 'сегодня' : dateFmt.format(d) }
}
// sentence ends text with one period: Intl short months already end in one.
export const sentence = text => text.endsWith('.') ? text : text + '.'

// plural picks the Russian form for n: plural(2, 'обмен', 'обмена', 'обменов').
const pluralRules = new Intl.PluralRules('ru-RU')
export function plural(n, one, few, many) {
  return { one, few, many, other: few }[pluralRules.select(n)] ?? many
}
export function formatStamp(iso) {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) || d.getFullYear() < 2000 ? '—' : stampFmt.format(d)
}
// formatLeft renders the time until an RFC3339 instant: "14:59", "2 ч 05 мин".
export function formatLeft(iso, now = Date.now()) {
  const ms = Date.parse(iso) - now
  if (!Number.isFinite(ms)) return ''
  if (ms <= 0) return 'истекает'
  const s = Math.floor(ms / 1000), h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60)
  if (h >= 24) return Math.floor(h / 24) + ' дн. ' + (h % 24) + ' ч'
  if (h > 0) return h + ' ч ' + String(m).padStart(2, '0') + ' мин'
  return m + ':' + String(s % 60).padStart(2, '0')
}

const statuses = {
  clean: ['Проверено', 'ok'], observed: ['Совпадение', 'info'], masked: ['Замаскировано', 'accent'],
  redacted: ['Удалено', 'accent'], passed: ['Пропущено без проверки', 'muted'], dropped: ['Погашено', 'dropped'], blocked: ['Заблокировано', 'danger'],
}
export const statusLabel = s => statuses[s]?.[0] || s || '—'
export const statusTone = s => statuses[s]?.[1] || 'muted'

const reasons = {
  telemetry_dropped: 'Телеметрия погашена локально (200 OK)',
  telemetry_blocked: 'Телеметрия заблокирована политикой',
  file_operation: 'Файловая операция (Files API)',
  unregistered_operation: 'Незарегистрированная операция на хосте провайдера',
  provider_credential: 'Обнаружены учётные данные провайдера',
}
export const reasonLabel = r => reasons[r] || r || ''

export function Status({ status, partial }) {
  return html`<span class="badge ${statusTone(status)}">${statusLabel(status)}</span>${partial && html` <span class="badge warn" title="Поток получен не полностью">Частично</span>`}`
}

// --- Policy vocabulary ------------------------------------------------------------

export const modes = {
  mask: { label: 'Mask', tone: 'mask' },
  redact: { label: 'Redact', tone: 'redact' },
  observe: { label: 'Observe', tone: 'observe' },
}
export const modeLabel = mode => modes[mode]?.label || mode || '—'
export const modeTone = mode => modes[mode]?.tone || 'muted'
export const actionLabels = { enforce: 'Enforce', observe: 'Observe', disabled: 'Off' }
export const actionTitles = { enforce: 'Маскирует', observe: 'Только наблюдение', disabled: 'Выключено' }
export const maskModes = ['token', 'alias', 'redact']
export const maskLabels = { token: 'Token', alias: 'Alias', redact: 'Redact' }
export const maskTitles = {
  token: 'Обратимый маркер [dlp:тип:id], восстанавливается в ответе',
  alias: 'Правдоподобное значение того же вида, восстанавливается в ответе',
  redact: 'Имя типа без восстановления: значение не возвращается',
}
export const ttlOptions = [[0, 'Постоянно'], [900, '15 мин'], [3600, '1 час'], [28800, '8 часов'], [86400, '24 часа']]
export const categoryLabels = { SECRETS: 'Секреты', PII: 'PII', MIXED: 'Смешанная' }
export const tierLabels = { structured: 'structured', vendor: 'vendor', contextual: 'contextual', generic: 'generic' }

// opt normalizes registry entries that may be strings or objects.
export function opt(e) {
  if (e == null) return { id: '', label: '' }
  if (typeof e !== 'object') return { id: String(e), label: String(e) }
  const id = e.id ?? e.name ?? e.value ?? ''
  return { ...e, id, label: e.title || e.label || e.name || id, hint: e.description || e.hint || '' }
}
export const opts = list => (list || []).map(opt)

// --- UI primitives -----------------------------------------------------------------

export function Notice({ children, tone = 'muted', role = 'status' }) {
  return html`<p class="notice ${tone}" role=${role}>${children}</p>`
}

export function Loading() {
  return html`<p class="notice muted loading" role="status" aria-live="polite">Загрузка…</p>`
}

// ErrorNotice renders an ApiError with its locators.
export function ErrorNotice({ error }) {
  if (!error) return null
  const e = typeof error === 'string' ? { message: error } : error
  return html`<div class="notice danger" role="alert"><strong>${e.message}</strong>
    ${(e.field || e.rule || e.detail) && html`<span class="small block">${[e.field && 'Поле: ' + e.field, e.rule && 'Правило: ' + e.rule, e.detail].filter(Boolean).join(' · ')}</span>`}
    ${e.conflict && html`<span class="small block">Кто-то изменил политику. Обновите данные и повторите.</span>`}</div>`
}

export function ReasonField({ value, onChange, label = 'Причина (в журнал аудита)', placeholder = 'Необязательно' }) {
  return html`<label class="field"><span class="field-label">${label}</span>
    <input type="text" placeholder=${placeholder} value=${value} maxLength="500" onInput=${e => onChange(e.currentTarget.value)}/></label>`
}

// Segmented is a single-choice button group. Options are [value, label,
// tone, title]; label names the group for assistive technology.
export function Segmented({ value, options, onChange, disabled, label, labelledBy, small }) {
  return html`<div class=${'segmented' + (small ? ' small' : '')} role="radiogroup" aria-label=${labelledBy ? null : label} aria-labelledby=${labelledBy}>
    ${options.map(([v, l, tone, title]) => html`<button type="button" role="radio" aria-checked=${v === value} title=${title}
      class=${tone ? 'tone-' + tone : ''} disabled=${disabled} onClick=${() => v !== value && onChange(v)}>${l}</button>`)}
  </div>`
}

// mixedLabel describes a group whose rules disagree: "16/19 Enforce".
const mixedLabel = (counts, labels) => Object.entries(counts).filter(([, n]) => n > 0).map(([k, n]) => `${labels[k]} ${n}`).join(' · ')

export function Toggle({ checked, onChange, disabled, label, title }) {
  return html`<button type="button" role="switch" aria-checked=${!!checked} aria-label=${label} title=${title || label}
    class=${'switch' + (checked ? ' on' : '')} disabled=${disabled} onClick=${() => onChange(!checked)}><span class="knob"></span></button>`
}

// TriSwitch is the Enforce / Observe / Off action control. A null value is
// a mixed group: no option is selected and mixed names the split.
export function TriSwitch({ value, onChange, disabled, inherited, mixed, label = 'Действие' }) {
  return html`<div class=${'tri' + (inherited ? ' inherited' : '') + (value == null ? ' mixed' : '')} role="radiogroup" aria-label=${label}>
    ${['enforce', 'observe', 'disabled'].map(a => html`<button type="button" role="radio" aria-checked=${value === a}
      class=${'tri-' + a} title=${actionTitles[a]} disabled=${disabled} onClick=${() => onChange(a)}>${actionLabels[a]}</button>`)}
    ${value == null && mixed && html`<span class="mixed-note" title="Правила группы в разных состояниях">${mixedLabel(mixed, actionLabels)}</span>`}
  </div>`
}

// MaskSwitch is the Token / Alias / Redact mask mode control. allowed lists
// the modes the rule (or any rule of the group) supports; a null value is
// a mixed group.
export function MaskSwitch({ value, onChange, disabled, inherited, allowed = maskModes, mixed, label = 'Режим маскирования', hint = {} }) {
  return html`<div class=${'tri mask' + (inherited ? ' inherited' : '') + (value == null ? ' mixed' : '')} role="radiogroup" aria-label=${label}>
    ${maskModes.map(m => html`<button type="button" role="radio" aria-checked=${value === m} class=${'mask-' + m}
      title=${allowed.includes(m) ? maskTitles[m] : hint[m] || 'Недоступно для этого правила'} disabled=${disabled || !allowed.includes(m)}
      onClick=${() => onChange(m)}>${maskLabels[m]}</button>`)}
    ${value == null && mixed && html`<span class="mixed-note" title="Правила группы маскируют по-разному">${mixedLabel(mixed, maskLabels)}</span>`}
  </div>`
}

// uniform is the value every rule of a group shares, or null when they differ.
export function uniform(counts, total) {
  if (!total) return null
  const all = Object.entries(counts).find(([, n]) => n === total)
  return all ? all[0] : null
}

// Chips edits a string list: Enter or comma adds, Backspace removes the last.
export function Chips({ value = [], onChange, placeholder = 'Добавить…', suggestions, mono, disabled, id }) {
  const [draft, setDraft] = useState('')
  const listID = useRef('dl-' + Math.random().toString(36).slice(2)).current
  const add = raw => {
    const items = raw.split(/[,\n]/).map(s => s.trim()).filter(Boolean)
    if (!items.length) return
    onChange([...new Set([...value, ...items])])
    setDraft('')
  }
  return html`<div class=${'chips-input' + (disabled ? ' disabled' : '')}>
    ${value.map((v, i) => html`<span class=${'chip-item' + (mono ? ' mono' : '')} key=${v}>${v}
      ${!disabled && html`<button type="button" aria-label=${'Убрать ' + v} onClick=${() => onChange(value.filter((_, j) => j !== i))}>×</button>`}</span>`)}
    ${!disabled && html`<input id=${id} type="text" value=${draft} placeholder=${value.length ? '' : placeholder} list=${suggestions?.length ? listID : null}
      onInput=${e => { const v = e.currentTarget.value; if (v.endsWith(',')) add(v); else setDraft(v) }}
      onKeyDown=${e => {
        if (e.key === 'Enter') { e.preventDefault(); add(draft) }
        else if (e.key === 'Backspace' && !draft && value.length) onChange(value.slice(0, -1))
      }}
      onBlur=${() => draft && add(draft)}/>`}
    ${suggestions?.length > 0 && html`<datalist id=${listID}>${suggestions.map(s => { const o = opt(s); return html`<option value=${o.id}>${o.label !== o.id ? o.label : ''}</option>` })}</datalist>`}
  </div>`
}

// Field labels one input. A group field (radio groups, check rows) is a
// div whose children name it through labelId instead of a <label>, so a
// click on the caption does not press the first button.
export function Field({ label, hint, error, children, wide, group, labelId }) {
  const cls = 'field' + (wide ? ' wide' : '') + (error ? ' invalid' : '')
  const tail = error ? html`<small class="danger-text" role="alert">${error}</small>` : hint && html`<small class="muted">${hint}</small>`
  return group ? html`<div class=${cls}><span class="field-label" id=${labelId}>${label}</span>${children}${tail}</div>`
    : html`<label class=${cls}><span class="field-label">${label}</span>${children}${tail}</label>`
}

// uniqueOpts drops repeated registry entries (same id).
export const uniqueOpts = list => opts(list).filter((o, i, all) => o.id && all.findIndex(x => x.id === o.id) === i)

// Modal is a dialog over the page; Escape and the backdrop close it.
export function Modal({ title, onClose, children, wide }) {
  useEffect(() => {
    const k = e => { if (e.key === 'Escape') onClose() }
    addEventListener('keydown', k)
    return () => removeEventListener('keydown', k)
  }, [])
  return html`<div class="modal-backdrop" onClick=${e => { if (e.target === e.currentTarget) onClose() }}>
    <section class=${'modal' + (wide ? ' wide' : '')} role="dialog" aria-modal="true" aria-label=${title}>
      <header class="modal-head"><h2>${title}</h2><button type="button" class="icon" aria-label="Закрыть" onClick=${onClose}>×</button></header>
      <div class="modal-body">${children}</div>
    </section>
  </div>`
}

export function Kpi({ label, value, note, tone }) {
  return html`<div class=${'kpi' + (tone ? ' tone-' + tone : '')}><dt>${label}</dt><dd>${value}</dd>${note && html`<small class="muted">${note}</small>`}</div>`
}

// download saves text as a file without leaving the page.
export function download(name, text, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([text], { type }))
  const a = document.createElement('a')
  a.href = url; a.download = name
  document.body.appendChild(a); a.click(); a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export const slug = s => s.toLowerCase().normalize('NFKD').replace(/[̀-ͯ]/g, '')
  .replace(/[а-яё]/g, c => ({ а: 'a', б: 'b', в: 'v', г: 'g', д: 'd', е: 'e', ё: 'e', ж: 'zh', з: 'z', и: 'i', й: 'y', к: 'k', л: 'l', м: 'm', н: 'n', о: 'o', п: 'p', р: 'r', с: 's', т: 't', у: 'u', ф: 'f', х: 'h', ц: 'c', ч: 'ch', ш: 'sh', щ: 'sch', ъ: '', ы: 'y', ь: '', э: 'e', ю: 'yu', я: 'ya' })[c] ?? '')
  .replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 64)

// --- Journal text marking -------------------------------------------------------------

// Placeholders such as [dlp:email:AbC123] are the visible result of masking.
const placeholder = '\\[dlp:[^\\]\\s]{1,80}\\]'

// Replacements lists what masking put into a body, as the journal recorded
// it: each replacement in what the proxy sent, and each alias it restored
// from what the provider returned.
export function replacements(flow, kind) {
  const direction = { sent_request: 'request', received_response: 'response' }[kind]
  return direction ? (flow.hits || []).filter(h => h.direction === direction && !h.observed && h.replacement) : []
}

const escapeRegExp = s => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')

function spellings(value) {
  const out = new Set([value, value.replace(/[^\x00-\x7f]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'))])
  if (/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(value)) out.add(String(Number(value)))
  return out
}

const matchers = new Map()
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

// byteSlices cuts text at UTF-8 byte spans (Go offsets) into plain and marked
// segments. Overlapping spans are skipped after the first.
export function byteSlices(text, spans) {
  const bytes = new TextEncoder().encode(text || ''), dec = new TextDecoder()
  const out = []
  let pos = 0
  for (const s of [...spans].sort((a, b) => a.start - b.start)) {
    if (!Number.isInteger(s.start) || !Number.isInteger(s.end) || s.start < pos || s.end <= s.start || s.end > bytes.length) continue
    if (s.start > pos) out.push({ text: dec.decode(bytes.slice(pos, s.start)) })
    out.push({ ...s, text: dec.decode(bytes.slice(s.start, s.end)), mark: true })
    pos = s.end
  }
  if (pos < bytes.length) out.push({ text: dec.decode(bytes.slice(pos)) })
  return out
}
