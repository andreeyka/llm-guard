import { useEffect, useRef, useState } from './vendor/preact-htm.js'
import { api, html, href, useFetch, sendJSON, formatCount, formatTime, formatExpiry, ReasonField, Notice, Loading } from './lib.js'
import { useCursorList, MoreButton } from './flows.js'
import { FoundValue, Replacement } from './findings.js'
import { RemoteStatus } from './rule-packs.js'
import { consoleFile, PromoteDialog } from './rule-promote.js'
import { can } from './transport.js'

export { consoleFile }

const categories = { PII: 'PII', SECRETS: 'Секреты' }
const sets = { pii: 'Встроенные: PII', secrets: 'Встроенные: секреты', secrets_gitleaks: 'Встроенные: gitleaks' }
// Filter by pack name so saved links survive updates, including project or console overlays.
const packSource = r => r.pack ? 'pack:' + r.pack.split('@')[0] : ''
const source = r => r.file === consoleFile ? 'console' : r.pack && r.file?.startsWith(r.pack + '/') ? packSource(r)
  : r.file ? 'file:' + r.file : r.set ? 'set:' + r.set : packSource(r)
export const sourceLabel = key => !key ? '—' : key === 'console' ? 'Консоль' : key.startsWith('pack:') ? 'Набор ' + key.slice(5)
  : key.startsWith('set:') ? (sets[key.slice(4)] || key.slice(4)) : key.slice(5)
const sourceTitle = r => [r.set && `Встроенный набор ${r.set}.yaml`, r.pack && `Набор ${r.pack}`, r.file].filter(Boolean).join(' → ')
const scopeTitle = scope => [
  ['Эндпоинты', scope.endpoints], ['Проверять поля', scope.paths], ['Пропускать поля', scope.exclude_paths],
].filter(([, patterns]) => patterns?.length).map(([label, patterns]) => `${label}: ${patterns.join(', ')}`).join('\n')
export const typeLabels = {
  email: 'Email', email_local_part: 'Имя ящика email', phone: 'Телефон', person_name: 'ФИО', address: 'Адрес',
  date_of_birth: 'Дата рождения', national_id: 'Личный номер', tax_id: 'Налоговый номер', business_registration_id: 'Рег. номер организации',
  passport: 'Паспорт', bank_card: 'Банковская карта', bank_account: 'Банковский счёт', iban: 'IBAN', bic: 'БИК / BIC',
  card_security_code: 'CVV / CVC', ip_address: 'IP-адрес', ip_network: 'IP-сеть', username: 'Имя пользователя', port: 'Порт',
  path_segment: 'Часть пути', asset_id: 'Идентификатор объекта', equipment_name: 'Имя оборудования', domain_name: 'Домен', secret: 'Секрет',
}
// state is what the console filters by: removed rules are no longer in the catalog.
const state = r => !r.active ? 'removed' : r.action === 'disabled' || r.action === 'observe' ? r.action : 'enforce'
const states = { enforce: ['Включено', 'ok'], observe: ['Наблюдение', 'info'], disabled: ['Отключено', 'muted'], removed: ['Нет в каталоге', 'warn'] }
const actionLabel = a => states[a]?.[0] || a
const matchState = (r, wanted) => wanted === 'console' ? !!r.configured : wanted === 'temporary' ? !!r.expires : state(r) === wanted
const stateTitles = { enforce: 'Найденные значения защищаются', observe: 'Найденные значения записываются в журнал, но не маскируются',
  disabled: 'Правило не применяется', removed: 'Правило есть в журнале, но удалено из текущего каталога' }

const ruleSizes = [25, 50, 100]
const defaults = { sort: 'count', dir: 'desc', size: '50' }
const filterKeys = ['q', 'category', 'state', 'hits', 'source', 'type', 'tag']
const seenAt = r => r.last_seen ? Date.parse(r.last_seen) : 0
const order = {
  id: (a, b) => a.id.localeCompare(b.id),
  category: (a, b) => (a.category || '').localeCompare(b.category || ''),
  state: (a, b) => state(a).localeCompare(state(b)),
  source: (a, b) => sourceLabel(source(a)).localeCompare(sourceLabel(source(b))),
  count: (a, b) => a.count - b.count,
  last: (a, b) => seenAt(a) - seenAt(b),
}
// Text columns read naturally A→Z; numbers and dates open with the largest first.
const firstDir = { id: 'asc', category: 'asc', state: 'asc', source: 'asc', count: 'desc', last: 'desc' }

// Filter changes replace the history entry so typing does not flood "Back".
function setRuleQuery(query, changes, push = false) {
  const q = new URLSearchParams(query)
  for (const [k, v] of Object.entries(changes)) v && v !== defaults[k] ? q.set(k, v) : q.delete(k)
  if (!('page' in changes)) q.delete('page')
  const next = href(['rules'], q)
  push ? location.hash = next : location.replace(next)
}

function Highlight({ text, term }) {
  const i = term ? text.toLowerCase().indexOf(term) : -1
  if (i < 0) return text
  return [text.slice(0, i), html`<mark>${text.slice(i, i + term.length)}</mark>`, text.slice(i + term.length)]
}

function SortHeader({ id, label, query, num, title, cls }) {
  const sort = query.get('sort') || defaults.sort
  const dir = query.get('dir') || defaults.dir
  const active = sort === id
  const next = active ? (dir === 'asc' ? 'desc' : 'asc') : firstDir[id]
  return html`<th class=${[num ? 'num' : '', cls || ''].join(' ').trim()} aria-sort=${active ? (dir === 'asc' ? 'ascending' : 'descending') : null} scope="col">
    <button type="button" class=${'sort' + (active ? ' active' : '')} title=${title || 'Сортировать'}
      onClick=${() => setRuleQuery(query, { sort: id, dir: next })}>
      ${label}<span class="arrow" aria-hidden="true">${active ? (dir === 'asc' ? '▲' : '▼') : '↕'}</span>
    </button></th>`
}

function Pager({ page, pages, query }) {
  if (pages <= 1) return null
  const go = n => setRuleQuery(query, { page: n > 1 ? String(n) : '' }, true)
  // A short window around the current page keeps the bar the same width.
  const nums = [...new Set([1, page - 1, page, page + 1, pages])].filter(n => n >= 1 && n <= pages).sort((a, b) => a - b)
  const items = []
  nums.forEach((n, i) => {
    if (i && n - nums[i - 1] > 1) items.push(html`<span class="gap" aria-hidden="true">…</span>`)
    items.push(html`<button type="button" class="btn page-num" aria-current=${n === page ? 'page' : null} onClick=${() => go(n)}>${n}</button>`)
  })
  return html`<nav class="pager" aria-label="Страницы">
    <button type="button" class="btn" disabled=${page <= 1} onClick=${() => go(page - 1)} aria-label="Предыдущая страница">‹</button>
    ${items}
    <button type="button" class="btn" disabled=${page >= pages} onClick=${() => go(page + 1)} aria-label="Следующая страница">›</button>
  </nav>`
}

function RuleFilters({ query, rules, search }) {
  const present = pick => [...new Set(rules.flatMap(r => [pick(r)].flat()).filter(Boolean))].sort()
  const filtered = filterKeys.some(k => query.get(k))
  const select = (key, label, values, text) => html`<label><span>${label}</span>
      <select value=${query.get(key) || ''} onChange=${e => setRuleQuery(query, { [key]: e.target.value })}>
        <option value="">Все</option>
        ${values.map(v => html`<option value=${v}>${text(v)}</option>`)}
      </select></label>`
  const tags = present(r => r.tags)
  return html`<div class="toolbar" role="search">
    <label class="grow"><span>Поиск</span>
      <input type="search" ref=${search} placeholder="ID, название или тег: email, aws, token…" title="Клавиша / переводит фокус сюда" value=${query.get('q') || ''}
        onInput=${e => setRuleQuery(query, { q: e.target.value.trim() })}/></label>
    ${select('category', 'Категория', present(r => r.category), c => categories[c] || c)}
    <label><span>Состояние</span>
      <select value=${query.get('state') || ''} onChange=${e => setRuleQuery(query, { state: e.target.value })}>
        <option value="">Все</option>
        ${Object.entries(states).filter(([k]) => rules.some(r => state(r) === k)).map(([k, [label]]) => html`<option value=${k}>${label}</option>`)}
        ${rules.some(r => r.configured) && html`<option value="console">Переключены в консоли</option>`}
        <option value="temporary">Временно переключены</option>
      </select></label>
    ${select('source', 'Источник', present(r => [source(r), packSource(r)]), sourceLabel)}
    ${select('type', 'Что скрывает', present(r => r.types), t => typeLabels[t] || t)}
    ${tags.length > 0 && select('tag', 'Тег', tags, t => t)}
    <label><span>Срабатывания</span>
      <select value=${query.get('hits') || ''} onChange=${e => setRuleQuery(query, { hits: e.target.value })}>
        <option value="">Все</option><option value="1">Были</option><option value="0">Не было</option>
      </select></label>
    <button type="button" class="btn" disabled=${!filtered} onClick=${() => setRuleQuery(query, Object.fromEntries(filterKeys.map(k => [k, ''])))}>Сбросить</button>
    <span class="spacer"></span>
    <label><span>На странице</span>
      <select value=${query.get('size') || defaults.size} onChange=${e => setRuleQuery(query, { size: e.target.value })}>
        ${ruleSizes.map(n => html`<option value=${n}>${n}</option>`)}<option value="all">Все</option>
      </select></label>
  </div>`
}

function Summary({ rules }) {
  const n = k => rules.filter(r => state(r) === k).length
  const fired = rules.filter(r => r.count > 0)
  return html`<dl class="summary">
    <div><dt>Правил</dt><dd>${formatCount(rules.length)}</dd></div>
    <div><dt>Включено</dt><dd>${formatCount(n('enforce'))}</dd></div>
    ${n('observe') > 0 && html`<div class="observing"><dt>Наблюдение</dt><dd>${formatCount(n('observe'))}</dd></div>`}
    <div><dt>Отключено</dt><dd>${formatCount(n('disabled'))}</dd></div>
    ${n('removed') > 0 && html`<div><dt>Нет в каталоге</dt><dd>${formatCount(n('removed'))}</dd></div>`}
    ${rules.some(r => r.configured) && html`<div class="changed"><dt>Переключено в консоли</dt><dd>${formatCount(rules.filter(r => r.configured).length)}</dd></div>`}
    <div><dt>Временно переключены</dt><dd>${formatCount(rules.filter(r => r.expires).length)}</dd></div>
    <div><dt>Сработало</dt><dd>${formatCount(fired.length)}</dd></div>
    <div><dt>Срабатываний</dt><dd>${formatCount(fired.reduce((s, r) => s + r.count, 0))}</dd></div>
  </dl>`
}

const switchErrors = { 400: 'Неверное действие.', 401: 'Нужен ключ консоли.', 403: 'Запрос отклонён как межсайтовый.', 404: 'Правила нет в текущем каталоге.',
  422: 'Правило не удалось применить, каталог не изменён. Подробности в журнале сервера.' }

const lockedTitle = 'Только просмотр. Чтобы переключать правила из консоли, задайте rules: {console: write} в конфиге и перезапустите сервер.'

const modes = [
  ['enforce', 'Вкл', 'Маскировать найденные значения'],
  ['observe', 'Набл.', 'Наблюдение: находить и писать в журнал, но не маскировать'],
  ['disabled', 'Выкл', 'Не применять правило'],
]

// RuleMode switches a rule between masking, observing and off at runtime;
// the server keeps the choice in the console rules file.
function RuleMode({ rule, busy, locked, onSwitch }) {
  const current = busy || rule.action
  const changed = !!rule.configured
  const note = changed ? `Изменено в консоли. В файлах правил: ${actionLabel(rule.configured)}. ` : ''
  return html`<span class="switch-cell">
    <span class=${'modes' + (locked ? ' locked' : '')} role="radiogroup" aria-label=${'Режим правила ' + rule.id}>
      ${modes.map(([id, label, title]) => html`<button type="button" role="radio" aria-checked=${current === id ? 'true' : 'false'}
        class=${'mode-' + id} title=${note + (locked ? lockedTitle : title)} disabled=${locked || !!busy}
        onClick=${() => (current !== id || id !== 'enforce') && onSwitch(rule, id)}>${label}</button>`)}
    </span>
    ${changed && html`<span class="changed-dot" title=${note} aria-label="изменено в консоли"></span>`}
  </span>${rule.expires && html`<span class="block muted small" title=${`Временное переключение действует до ${formatExpiry(rule.expires)}`}>
    <span aria-hidden="true">◷</span> до <time datetime=${rule.expires}>${formatExpiry(rule.expires, true)}</time></span>`}`
}

// leaving says what changes when protection is taken off, for the confirmation.
const leaving = {
  disabled: ['Выключить', 'перестанут маскироваться в запросах к моделям.'],
  observe: ['Перевести в наблюдение', 'перестанут маскироваться и уйдут провайдеру как есть, но будут записываться в журнал.'],
}

// ConfirmBar floats over the page so the table does not move under the pointer.
function ConfirmBar({ rule, title, action, onYes, onNo }) {
  const yes = useRef(null)
  const [reason, setReason] = useState('')
  const [duration, setDuration] = useState('')
  useEffect(() => {
    yes.current?.focus()
    const esc = e => { if (e.key === 'Escape') onNo() }
    addEventListener('keydown', esc)
    return () => removeEventListener('keydown', esc)
  }, [])
  return html`<form class="confirm-bar audit-dialog" role="alertdialog" aria-labelledby="confirm-title" aria-describedby="confirm-text"
    onSubmit=${e => { e.preventDefault(); onYes({ reason: reason.trim() || undefined, for: duration || undefined }) }}>
    <div><strong id="confirm-title">${title || html`${leaving[action][0]} правило <code>${rule.id}</code>?`}</strong>
      <span id="confirm-text" class="block muted small">${title ? 'Найденные ими' : 'Найденные им'} значения ${leaving[action][1]}</span></div>
    <label class="field"><span class="field-label">Срок переключения</span>
      <select value=${duration} onChange=${e => setDuration(e.currentTarget.value)}>
        <option value="">Навсегда</option><option value="1h">1 час</option><option value="8h">8 часов</option>
        <option value="24h">1 день</option><option value="168h">7 дней</option></select></label>
    <${ReasonField} value=${reason} onChange=${setReason}/>
    <div class="row-actions"><button type="submit" class="btn danger" ref=${yes}>${leaving[action][0]}</button>
      <button type="button" class="btn" onClick=${onNo}>Отмена</button></div>
  </form>`
}

const triggers = { startup: 'при запуске', signal: 'по SIGHUP', watch: 'автоматически', manual: 'из консоли', console: 'правкой в консоли', promote: 'переносом в файл проекта', expiry: 'по истечении срока переключения', pack: 'сменой версии набора', remote: 'из общего источника' }
const changeLabels = { added: 'новый', modified: 'изменён', removed: 'удалён' }
const fileName = f => f.replace(/^rules\//, '').replace(/^endpoints\//, 'эндпоинты: ')

// LoadStatus tells whether the rule files on disk are what runs, and why not.
export function LoadStatus({ control, onLoaded, onPromoteAll, refresh = 0, hasTemporary = false }) {
  const [tick, setTick] = useState(0)
  const status = useFetch(api('rule-status'), tick + ':' + refresh)
  const [reloading, setReloading] = useState(false)
  const [failure, setFailure] = useState(null)
  // Poll so files changed on disk and automatic reloads show up without a refresh.
  useEffect(() => { const t = setInterval(() => setTick(n => n + 1), 5000); return () => clearInterval(t) }, [])
  const seen = useRef(null)
  const s = status.data
  useEffect(() => {
    if (!s) return
    const now = Date.now()
    const last = seen.current
    // A deadline can change without changing the effective rule YAML. Also
    // refresh temporary rows periodically using this same poll of the server.
    if (!last || last.revision !== s.revision || last.loadedAt !== s.loaded_at ||
        (hasTemporary && now - last.checkedAt >= 30000)) {
      seen.current = { revision: s.revision, loadedAt: s.loaded_at, checkedAt: now }
      if (last) onLoaded?.()
    }
  }, [s, hasTemporary])
  if (!s) return null
  const reload = () => {
    setReloading(true)
    setFailure(null)
    sendJSON('POST', api('rule-reload'), {}).then(
      () => { setReloading(false); setTick(n => n + 1) },
      e => { setReloading(false); setFailure(e.message) })
  }
  const t = formatTime(s.loaded_at)
  const diskFailure = s.error && !['pack', 'remote'].includes(s.attempt_by)
  const failedAt = diskFailure && formatTime(s.attempt_at)
  const watching = s.watch_seconds > 0
  const reloadButton = control && html`<button type="button" class="btn" disabled=${reloading} onClick=${reload}
    title="Перечитать файлы правил и эндпоинтов, как по SIGHUP">${reloading ? 'Перечитываю…' : 'Перечитать'}</button>`
  return html`<div class="load-status">
    ${s.remote && html`<${RemoteStatus} remote=${s.remote}/>`}
    ${s.expiry && html`<div class="notice danger" role="alert">
      <strong>Временное переключение не снято:</strong>${' '}
      ${s.expiry.rule && html`<code>${s.expiry.rule}</code> `}${s.expiry.kind === 'console_changed'
        ? 'файл консоли изменён на диске. Перечитайте правила.' : s.expiry.message}
      ${s.expiry.detail && html`<code>${s.expiry.detail}</code>`}
      <span class="block small">Сервер повторит попытку через 30 секунд.</span>
    </div>`}
    ${(s.packs || []).filter(p => p.error).map(p => html`<div class="notice danger" role="alert" key=${p.id || p.source}>
      Набор <strong>${p.name || p.source}</strong> не обновлён. <a href="#/rule-packs">Посмотреть ошибку</a></div>`)}
    ${diskFailure && html`<div class="notice danger" role="alert">
      <strong>Файлы правил не применены${failedAt ? ` (${failedAt.time}, ${triggers[s.attempt_by] || s.attempt_by})` : ''}.</strong>${' '}Работает предыдущая версия каталога.
      <span class="block">${s.error.file && html`Файл <code>${s.error.file}</code>`}${s.error.rule && html`, правило <code>${s.error.rule}</code>`}${s.error.field && html`, поле <code>${s.error.field}</code>`}${(s.error.file || s.error.rule) ? ': ' : ''}${s.error.message}${s.error.detail && html` — <code>${s.error.detail}</code>`}</span>
      ${!watching && html`<span class="block small">Исправьте файл и перечитайте правила${control ? '' : ' (SIGHUP)'}.</span>`}
    </div>`}
    ${s.changed.length > 0 && !diskFailure && html`<div class="notice warn" role="status">
      <span>На диске изменены файлы, которые ещё не применены: ${s.changed.map(c => html`<code title=${changeLabels[c.change]}>${fileName(c.file)}</code> `)}
        ${watching ? html`<span class="muted small">Подхватятся автоматически в течение ${formatCount(Math.ceil(s.watch_seconds * 2))} с.</span>` : control ? '' : html`<span class="small">Пошлите SIGHUP, чтобы применить.</span>`}</span>
      ${reloadButton}
    </div>`}
    ${s.orphans.length > 0 && html`<div class="notice warn" role="status">В <code>${consoleFile}</code> есть изменения правил, которых сейчас нет в каталоге:
      ${s.orphans.map(id => html`<code>${id}</code> `)}. Они ждут возвращения правила.</div>`}
    ${failure && html`<div class="notice danger" role="alert">${failure}</div>`}
    <p class="load-line muted small">
      <span>Каталог загружен ${t.time !== '—' ? `${t.time} ${t.date}` : ''} ${triggers[s.loaded_by] || s.loaded_by || ''}</span>
      <span title=${s.files.map(f => `${f.name}: ${f.kind === 'endpoints' ? 'эндпоинты' : formatCount(f.rules) + ' правил'}`).join('\n')}>
        файлов: ${formatCount(s.files.length)}</span>
      <span>${watching ? `файлы проверяются каждые ${formatCount(s.watch_seconds)} с` : 'автоподхват выключен (rules.watch)'}</span>
      <a href="#/rule-packs">Наборы правил</a>
      <a href="#/exceptions">Исключения</a>
      <a href="#/rule-report">Анализ правил</a>
      <a href="#/rule-history">История изменений</a>
      ${control && !s.remote && onPromoteAll && s.files.some(f => f.kind === 'console' && f.rules > 0) &&
        html`<button type="button" class="btn" onClick=${onPromoteAll}>Перенести все в файл…</button>`}
      ${!s.changed.length && !diskFailure && reloadButton}
    </p>
  </div>`
}

// BulkBar acts on the selected rules: every one of them changes, or none.
function BulkBar({ selected, rows, consoleIds, onSelect, onApply, onPromote, busy }) {
  const n = selected.size
  if (!n) return null
  const visible = rows.filter(r => selected.has(r.id)).length
  return html`<div class="bulk-bar" role="region" aria-label="Выбранные правила">
    <strong>Выбрано: ${formatCount(n)}</strong>${visible < n && html`<span class="muted small">(под фильтром ${formatCount(visible)})</span>`}
    <span class="spacer"></span>
    <button type="button" class="btn" disabled=${busy} onClick=${() => onApply('enforce')}>Включить</button>
    <button type="button" class="btn" disabled=${busy} onClick=${() => onApply('observe')} title="Находить и писать в журнал, но не маскировать">Наблюдать</button>
    <button type="button" class="btn danger" disabled=${busy} onClick=${() => onApply('disabled')}>Выключить</button>
    <button type="button" class="btn" disabled=${busy || !consoleIds.length} onClick=${() => onPromote(consoleIds)}
      title=${'Выбранные записи из ' + consoleFile + ': ' + consoleIds.length}>Перенести в файл…</button>
    <button type="button" class="btn" disabled=${busy} onClick=${() => onSelect(new Set())}>Снять выделение</button>
  </div>`
}

function MaskStyle({ style, refreshStatus }) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const [applied, setApplied] = useState(null)
  const [saved, setSaved] = useState(false)
  useEffect(() => { setApplied(null) }, [style])
  if (!style) return null
  if (!can('mask_style.set')) return html`<span class="chip">Стиль маскирования: ${style}</span>`
  const current = applied || style
  const change = async e => {
    const next = e.currentTarget.value
    e.currentTarget.value = current
    setPending(true)
    setError('')
    setSaved(false)
    try {
      const result = await sendJSON('PUT', api('mask-style'), { style: next, expected_style: current })
      setApplied(result.style)
      setSaved(true)
    } catch (err) {
      setError(err.status === 409 ? 'Настройки изменились или обновляются. Повторите выбор.' : 'Не удалось сохранить стиль маскирования.')
    } finally {
      refreshStatus()
      setPending(false)
    }
  }
  return html`<label class="field" title="Для новых обменов. Выбор сохраняется после перезапуска.">
    <span>Стиль маскирования</span>
    <select value=${current} onChange=${change} disabled=${pending}>
      <option value="classic">Classic · маркеры</option>
      <option value="enhanced">Enhanced · вымышленные значения</option>
    </select>
    ${error && html`<span class="warn" role="alert">${error}</span>`}
    <span class="small muted" role="status">${pending ? 'Применяю…' : saved ? 'Применено для новых обменов.' : ''}</span>
  </label>`
}

export function RuleList({ query = new URLSearchParams(), control = false, promote = false, maskStyle, refreshStatus }) {
  const [tick, setTick] = useState(0)
  const rules = useFetch(api('rules'), tick)
  const [busy, setBusy] = useState({})
  const [failure, setFailure] = useState(null)
  // A switch stays pending until the refreshed list shows its result.
  useEffect(() => { if (!rules.loading) setBusy({}) }, [rules.data, rules.loading])
  const [asking, setAsking] = useState(null)
  const [selected, setSelected] = useState(() => new Set())
  const [bulkBusy, setBulkBusy] = useState(false)
  // null closes the dialog; undefined IDs request every console entry, including orphan patches.
  const [promotion, setPromotion] = useState(null)
  const [movedTo, setMovedTo] = useState('')
  const onMoved = target => {
    setPromotion(null)
    setMovedTo(target)
    setSelected(new Set())
    setTick(t => t + 1)
  }
  const applyBulk = (ids, action, options) => {
    setAsking(null)
    setFailure(null)
    setBulkBusy(true)
    sendJSON('PUT', api('rule-actions'), { ids, action, ...options }).then(
      () => { setBulkBusy(false); setSelected(new Set()); setTick(t => t + 1) },
      e => { setBulkBusy(false); setFailure(`Правила не переключены: ${e.data?.error?.message || switchErrors[e.status] || e.message}`) })
  }
  const onBulk = action => {
    const ids = [...selected]
    if (action === 'enforce') applyBulk(ids, action)
    else setAsking({ ids, action })
  }
  const toggle = id => setSelected(s => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n })
  const apply = (rule, action, options) => {
    setAsking(null)
    setFailure(null)
    setBusy(b => ({ ...b, [rule.id]: action }))
    sendJSON('PUT', api(`rule-action?rule=${encodeURIComponent(rule.id)}`), { action, ...options }).then(
      () => setTick(t => t + 1),
      e => { setBusy(b => { const n = { ...b }; delete n[rule.id]; return n }); setFailure(`${rule.id}: ${e.data?.error?.message || switchErrors[e.status] || e.message}`) })
  }
  const onSwitch = (rule, action) => action === 'enforce' ? apply(rule, action) : setAsking({ rule, action })
  const search = useRef(null)
  useEffect(() => {
    const focus = e => {
      if (e.key === '/' && !e.ctrlKey && !e.metaKey && !/^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName)) {
        e.preventDefault()
        search.current?.focus()
      }
    }
    addEventListener('keydown', focus)
    return () => removeEventListener('keydown', focus)
  }, [])
  const all = rules.data || []
  const term = (query.get('q') || '').toLowerCase()
  const category = query.get('category'), wanted = query.get('state'), hits = query.get('hits')
  const src = query.get('source'), type = query.get('type'), tag = query.get('tag')
  const matches = r => !term || r.id.toLowerCase().includes(term) || (r.title || '').toLowerCase().includes(term) || (r.tags || []).some(t => t.includes(term))
  const rows = all.filter(r => matches(r) && (!category || r.category === category) &&
    (!wanted || matchState(r, wanted)) && (!hits || (hits === '1') === (r.count > 0)) &&
    (!src || source(r) === src || packSource(r) === src) && (!type || (r.types || []).includes(type)) && (!tag || (r.tags || []).includes(tag)))
  const sort = order[query.get('sort')] ? query.get('sort') : defaults.sort
  const sign = (query.get('dir') || defaults.dir) === 'asc' ? 1 : -1
  // Ties fall back to the ID so equal rows never swap places between renders.
  rows.sort((a, b) => sign * order[sort](a, b) || order.id(a, b))
  const sizeParam = query.get('size') || defaults.size
  const size = sizeParam === 'all' ? Math.max(rows.length, 1) : ruleSizes.includes(Number(sizeParam)) ? Number(sizeParam) : Number(defaults.size)
  const pages = Math.max(1, Math.ceil(rows.length / size))
  const page = Math.min(pages, Math.max(1, Number(query.get('page')) || 1))
  const shown = rows.slice((page - 1) * size, page * size)
  const peak = Math.max(1, ...all.map(r => r.count))
  const headers = [['id', 'Правило'], ['category', 'Категория'], ['state', 'Состояние'], ['source', 'Источник', 'Набор или файл, где правило задано или изменено', false, 'col-source'],
    ['count', 'Срабатываний', '', true], ['last', 'Последнее', 'Время последнего срабатывания', false, 'col-last']]
  const consoleIds = all.filter(r => r.active && r.file === consoleFile && selected.has(r.id)).map(r => r.id)
  const selectable = rows.filter(r => r.active)
  const allSelected = selectable.length > 0 && selectable.every(r => selected.has(r.id))
  return html`<section class="pane list-pane rules-pane">
    <div class="toolbar head">
      <h1 class="toolbar-title">Правила</h1>
      ${rules.data && html`<${Summary} rules=${all}/>`}
      <span class="spacer"></span>
      <${MaskStyle} style=${maskStyle} refreshStatus=${refreshStatus}/>
      ${rules.data && html`<span class=${'chip mode' + (control ? ' write' : '')} title=${control ? 'rules.console: write — правила можно включать и выключать прямо здесь' : lockedTitle}>
        ${control ? 'Переключение разрешено' : 'Только просмотр'}</span>`}
      <button type="button" class="btn" onClick=${() => setTick(t => t + 1)} disabled=${rules.loading} title="Загрузить свежие счётчики">Обновить</button>
      ${control && html`<a class="btn primary" href="#/rule-editor">Новое правило</a>`}
    </div>
    <${LoadStatus} control=${control} refresh=${movedTo} onPromoteAll=${() => setPromotion({})} hasTemporary=${all.some(r => r.expires)} onLoaded=${() => setTick(t => t + 1)}/>
    ${promotion && html`<${PromoteDialog} ids=${promotion.ids} writable=${promote} onClose=${() => setPromotion(null)} onMoved=${onMoved}/>`}
    ${movedTo && html`<div class="notice ok switch-error" role="status"><span>Записи перенесены в <code>${movedTo}</code>.</span>
      <button type="button" class="link" onClick=${() => setMovedTo('')}>Скрыть</button></div>`}
    ${query.get('saved') && html`<div class="notice ok switch-error" role="status"><span>Правило <code>${query.get('saved')}</code> сохранено и применено.</span>
      <button type="button" class="link" onClick=${() => setRuleQuery(query, { saved: '' })}>Скрыть</button></div>`}
    ${rules.data && html`<${RuleFilters} query=${query} rules=${all} search=${search}/>`}
    ${asking && html`<${ConfirmBar} key=${asking} rule=${asking.rule} action=${asking.action}
      title=${asking.ids && `${leaving[asking.action][0]} выбранные правила (${formatCount(asking.ids.length)})?`}
      onYes=${options => asking.ids ? applyBulk(asking.ids, asking.action, options) : apply(asking.rule, asking.action, options)}
      onNo=${() => setAsking(null)}/>`}
    ${control && html`<${BulkBar} selected=${selected} rows=${rows} consoleIds=${consoleIds} onPromote=${ids => setPromotion({ ids })} onSelect=${setSelected} onApply=${onBulk} busy=${bulkBusy}/>`}
    ${failure && html`<div class="notice danger switch-error" role="alert">${failure}<button type="button" class="link" onClick=${() => setFailure(null)}>Скрыть</button></div>`}
    ${rules.error ? html`<${Notice} tone="danger">${rules.error}<//>` : !rules.data ? html`<${Loading}/>` : html`
    <div class="table-scroll">
      <table class="grid rules">
        <colgroup>${control && html`<col class="c-pick"/>`}<col class="c-id"/><col class="c-cat"/><col class="c-state"/><col class="c-source col-source"/><col class="c-count"/><col class="c-last col-last"/><col class="c-links"/></colgroup>
        <thead><tr>
          ${control && html`<th scope="col" class="pick"><input type="checkbox" aria-label="Выбрать все правила под фильтром" title="Все правила под фильтром, на всех страницах"
            checked=${allSelected} disabled=${!selectable.length}
            onChange=${e => setSelected(s => { const n = new Set(s); selectable.forEach(r => e.target.checked ? n.add(r.id) : n.delete(r.id)); return n })}/></th>`}
          ${headers.map(([id, label, title, num, cls]) => html`<${SortHeader} key=${id} id=${id} label=${label} title=${title} num=${num} cls=${cls} query=${query}/>`)}
          <th scope="col">Ссылки</th>
        </tr></thead>
        <tbody>${shown.map(r => {
          const [label, tone] = states[state(r)]
          const t = r.last_seen && formatTime(r.last_seen)
          return html`<tr key=${r.id} class=${'rule' + (r.count > 0 ? '' : ' idle') + (selected.has(r.id) ? ' picked' : '')} data-rule=${r.id}>
          ${control && html`<td class="pick">${r.active && html`<input type="checkbox" aria-label=${'Выбрать ' + r.id} checked=${selected.has(r.id)} onChange=${() => toggle(r.id)}/>`}</td>`}
          <th scope="row" class="truncate" title=${r.title ? `${r.id} — ${r.title}` : r.id}>
            ${r.scope && html`<span class="badge" title=${scopeTitle(r.scope)} aria-label=${scopeTitle(r.scope)}>огр.</span>`}
            <span class="mono"><a href=${href(['rules', r.id])} title="Аналитика правила"><${Highlight} text=${r.id} term=${term}/></a></span>
            ${(r.title || r.tags?.length > 0) && html`<span class="rule-meta">${r.title && html`<span class="muted"><${Highlight} text=${r.title} term=${term}/></span>`}${(r.tags || []).map(t => html`<button type="button" class="tag" title="Показать правила с этим тегом" onClick=${() => setRuleQuery(query, { tag: t })}>${t}</button>`)}</span>`}
          </th>
          <td>${r.category ? html`<span class=${'badge ' + (r.category === 'SECRETS' ? 'danger' : 'info')}>${categories[r.category] || r.category}</span>` : '—'}</td>
          <td>${r.active ? html`<${RuleMode} rule=${r} busy=${busy[r.id]} locked=${!control} onSwitch=${onSwitch}/>`
            : html`<span class=${'badge ' + tone} title=${stateTitles[state(r)]}>${label}</span>`}</td>
          <td class="muted truncate col-source" title=${sourceTitle(r)}>${r.pack && source(r) === packSource(r) ? r.pack : sourceLabel(source(r))}
            ${r.pack && source(r) !== packSource(r) && html`<small class="block">${r.pack}</small>`}</td>
          <td class="num">${r.count > 0 ? html`<span class="bar" aria-hidden="true"><span style=${{ width: Math.max(4, Math.round(r.count / peak * 100)) + '%' }}></span></span><span class="count">${formatCount(r.count)}</span>` : html`<span class="muted">0</span>`}</td>
          <td class="col-last">${t ? html`<span class="time">${t.time}</span> <span class="muted small">${t.date}</span>` : html`<span class="muted">—</span>`}</td>
          <td class="links">
            ${r.count > 0 && html`<a href=${href(['rules', r.id, 'hits'])}>Все</a>`}
            ${r.last_hit && html`<a href=${href(['flows', r.last_flow, 'findings', r.last_hit], { rule: r.id })} title="Открыть последнее срабатывание">Последнее</a>`}
            ${r.revision && html`<a href=${href(['rules', r.id, 'versions', r.revision])}>YAML</a>`}
            ${control && r.active && html`<a href=${href(['rule-editor', r.id])}>Изменить</a>`}
            <a href=${href(['rule-history'], { rule: r.id })} title="История изменений правила">История</a>
          </td></tr>`
        })}</tbody>
      </table>
      ${!all.length ? html`<${Notice}>Правил нет.<//>` : !rows.length && html`<${Notice}>Под фильтр ничего не попало.<//>`}
    </div>
    ${rows.length > 0 && html`<div class="table-foot">
      <span class="muted">${formatCount((page - 1) * size + 1)}–${formatCount((page - 1) * size + shown.length)} из ${formatCount(rows.length)}${rows.length !== all.length ? ` (всего ${formatCount(all.length)})` : ''}</span>
      <span class="spacer"></span>
      <${Pager} page=${page} pages=${pages} query=${query}/>
    </div>`}`}
  </section>`
}

export function RuleHits({ rule, query, selected }) {
  const size = 50
  const list = useCursorList(api(`rule-hits?rule=${encodeURIComponent(rule)}&limit=${size}`))
  return html`
    <div class="toolbar"><h2 class="toolbar-title">Срабатывания правила <code>${rule}</code></h2><span class="spacer"></span>
      <a class="btn" href="#/rules">Все правила</a></div>
    <div class="table-scroll">
      <table class="grid compact">
        <thead><tr><th>Обмен</th><th>Тип</th><th>Направление</th><th>Найдено</th><th>Подмена</th><th>Поле</th></tr></thead>
        <tbody>${list.items.map(h => {
          const link = href(['flows', h.flow_id, 'findings', h.id], query)
          return html`<tr key=${h.flow_id + h.id} class=${h.flow_id === selected ? 'selected' : ''} onClick=${() => { location.hash = link }}>
            <td><a class="mono" href=${link} onClick=${e => e.stopPropagation()}>${h.flow_id.slice(0, 8)}</a></td>
            <td>${h.type}</td><td>${h.direction === 'response' ? 'Ответ' : 'Запрос'}</td>
            <td class="truncate"><${FoundValue} hit=${h}/></td>
            <td><${Replacement} hit=${h}/></td><td class="mono truncate">${h.path || '—'}</td></tr>`
        })}</tbody>
      </table>
      ${list.loading && !list.items.length && html`<${Loading}/>`}
      ${!list.loading && !list.error && !list.items.length && html`<${Notice}>Срабатываний нет.<//>`}
      <${MoreButton} list=${list} size=${size}/>
    </div>`
}

export function RuleVersion({ rule, revision, control }) {
  const v = useFetch(api(`rule-version?rule=${encodeURIComponent(rule)}&revision=${encodeURIComponent(revision || '')}`))
  return html`<section class="page">
    <a class="back" href="#/rules">← Все правила</a>
    <div class="editor-head"><h1>Правило <code>${rule}</code></h1><span class="spacer"></span>
      <a class="btn" href=${href(['rule-history'], { rule })}>История</a>
      ${control && html`<a class="btn" href=${href(['rule-editor'], { from: rule })} title="Новое правило проекта на основе этого">Копировать</a>
        <a class="btn primary" href=${href(['rule-editor', rule])}>Изменить</a>`}</div>
    <p class="muted">Версия каталога ${revision}</p>
    ${v.error ? html`<${Notice} tone="danger">${v.error}<//>` : !v.data ? html`<${Loading}/>` : html`<pre class="code">${v.data.yaml}</pre>`}
  </section>`
}
