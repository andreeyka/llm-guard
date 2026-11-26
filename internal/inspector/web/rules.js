import { useEffect, useRef, useState } from './vendor/preact-htm.js'
import { html, href, useFetch, putJSON, formatCount, formatTime, Notice, Loading } from './lib.js'
import { useCursorList, MoreButton } from './flows.js'

const categories = { PII: 'PII', SECRETS: 'Секреты' }
const origins = { custom: 'Проект', 'python-baseline': 'Python', 'go-baseline': 'Go', 'merged-policy': 'Объединённое' }
const originTitles = {
  custom: 'Правило проекта', 'python-baseline': 'Перенесено из закреплённой политики на Python',
  'go-baseline': 'Добавлено из закреплённой базы на Go', 'merged-policy': 'Сведено из нескольких политик',
}
// state is what the console filters by: removed rules are no longer in the catalog.
const state = r => !r.active ? 'removed' : r.action === 'disabled' ? 'disabled' : 'enforce'
const states = { enforce: ['Включено', 'ok'], disabled: ['Отключено', 'muted'], removed: ['Нет в каталоге', 'warn'] }
const actionLabel = a => states[a]?.[0] || a
// matchState also accepts "console": rules switched from the console.
const matchState = (r, wanted) => wanted === 'console' ? !!r.configured : state(r) === wanted
const stateTitles = { enforce: 'Найденные значения защищаются', disabled: 'Правило не применяется', removed: 'Правило есть в журнале, но удалено из текущего каталога' }

const ruleSizes = [25, 50, 100]
const defaults = { sort: 'count', dir: 'desc', size: '50' }
const filterKeys = ['q', 'category', 'state', 'hits']
const seenAt = r => r.last_seen ? Date.parse(r.last_seen) : 0
const order = {
  id: (a, b) => a.id.localeCompare(b.id),
  category: (a, b) => (a.category || '').localeCompare(b.category || ''),
  state: (a, b) => state(a).localeCompare(state(b)),
  origin: (a, b) => (origins[a.origin] || a.origin || '').localeCompare(origins[b.origin] || b.origin || ''),
  count: (a, b) => a.count - b.count,
  last: (a, b) => seenAt(a) - seenAt(b),
}
// Text columns read naturally A→Z; numbers and dates open with the largest first.
const firstDir = { id: 'asc', category: 'asc', state: 'asc', origin: 'asc', count: 'desc', last: 'desc' }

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

function SortHeader({ id, label, query, num, title }) {
  const sort = query.get('sort') || defaults.sort
  const dir = query.get('dir') || defaults.dir
  const active = sort === id
  const next = active ? (dir === 'asc' ? 'desc' : 'asc') : firstDir[id]
  return html`<th class=${num ? 'num' : ''} aria-sort=${active ? (dir === 'asc' ? 'ascending' : 'descending') : null} scope="col">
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
  const present = key => [...new Set(rules.map(r => r[key]).filter(Boolean))].sort()
  const filtered = filterKeys.some(k => query.get(k))
  return html`<div class="toolbar" role="search">
    <label class="grow"><span>Поиск по ID</span>
      <input type="search" ref=${search} placeholder="email, aws, token…" title="Клавиша / переводит фокус сюда" value=${query.get('q') || ''}
        onInput=${e => setRuleQuery(query, { q: e.target.value.trim() })}/></label>
    <label><span>Категория</span>
      <select value=${query.get('category') || ''} onChange=${e => setRuleQuery(query, { category: e.target.value })}>
        <option value="">Все</option>
        ${present('category').map(c => html`<option value=${c}>${categories[c] || c}</option>`)}
      </select></label>
    <label><span>Состояние</span>
      <select value=${query.get('state') || ''} onChange=${e => setRuleQuery(query, { state: e.target.value })}>
        <option value="">Все</option>
        ${Object.entries(states).filter(([k]) => rules.some(r => state(r) === k)).map(([k, [label]]) => html`<option value=${k}>${label}</option>`)}
        ${rules.some(r => r.configured) && html`<option value="console">Изменены в консоли</option>`}
      </select></label>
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
    <div><dt>Отключено</dt><dd>${formatCount(n('disabled'))}</dd></div>
    ${n('removed') > 0 && html`<div><dt>Нет в каталоге</dt><dd>${formatCount(n('removed'))}</dd></div>`}
    ${rules.some(r => r.configured) && html`<div class="changed"><dt>Изменено в консоли</dt><dd>${formatCount(rules.filter(r => r.configured).length)}</dd></div>`}
    <div><dt>Сработало</dt><dd>${formatCount(fired.length)}</dd></div>
    <div><dt>Срабатываний</dt><dd>${formatCount(fired.reduce((s, r) => s + r.count, 0))}</dd></div>
  </dl>`
}

const switchErrors = { 400: 'Неверное действие.', 401: 'Нужен ключ консоли.', 403: 'Запрос отклонён как межсайтовый.', 404: 'Правила нет в текущем каталоге.',
  422: 'Правило не удалось применить, каталог не изменён. Подробности в журнале сервера.' }

// RuleSwitch turns a rule on or off at runtime; the server keeps the choice
// in console-actions.json across reloads and restarts.
const lockedTitle = 'Только просмотр. Чтобы переключать правила из консоли, задайте rules: {console: write} в конфиге и перезапустите сервер.'

function RuleSwitch({ rule, busy, locked, onSwitch }) {
  const on = (busy || rule.action) === 'enforce'
  const changed = !!rule.configured
  const title = (changed ? `Изменено в консоли. В файлах правил: ${actionLabel(rule.configured)}. ` : '') +
    (locked ? lockedTitle : on ? 'Нажмите, чтобы выключить' : 'Нажмите, чтобы включить')
  return html`<span class="switch-cell">
    <button type="button" role="switch" class=${'switch' + (on ? ' on' : '') + (locked ? ' locked' : '')} aria-checked=${on ? 'true' : 'false'}
      aria-label=${'Правило ' + rule.id} title=${title} disabled=${locked || !!busy} onClick=${() => onSwitch(rule, on ? 'disabled' : 'enforce')}>
      <span class="knob"></span></button>
    <span class=${'switch-label' + (on ? ' on' : '')}>${on ? 'Включено' : 'Отключено'}</span>
    ${changed && html`<span class="changed-dot" title=${'Изменено в консоли. В файлах правил: ' + actionLabel(rule.configured)} aria-label="изменено в консоли"></span>`}
  </span>`
}

// ConfirmBar floats over the page so the table does not move under the pointer.
function ConfirmBar({ rule, onYes, onNo }) {
  const yes = useRef(null)
  useEffect(() => {
    yes.current?.focus()
    const esc = e => { if (e.key === 'Escape') onNo() }
    addEventListener('keydown', esc)
    return () => removeEventListener('keydown', esc)
  }, [rule.id])
  return html`<div class="confirm-bar" role="alertdialog" aria-labelledby="confirm-title" aria-describedby="confirm-text">
    <div><strong id="confirm-title">Выключить правило <code>${rule.id}</code>?</strong>
      <span id="confirm-text" class="block muted small">Найденные им значения перестанут маскироваться в запросах к моделям.</span></div>
    <button type="button" class="btn danger" ref=${yes} onClick=${onYes}>Выключить</button>
    <button type="button" class="btn" onClick=${onNo}>Отмена</button>
  </div>`
}

export function RuleList({ query = new URLSearchParams(), control = false }) {
  const [tick, setTick] = useState(0)
  const rules = useFetch('/api/v1/rules', tick)
  const [busy, setBusy] = useState({})
  const [failure, setFailure] = useState(null)
  // A switch stays pending until the refreshed list shows its result.
  useEffect(() => { if (!rules.loading) setBusy({}) }, [rules.data, rules.loading])
  const [asking, setAsking] = useState(null)
  const apply = (rule, action) => {
    setAsking(null)
    setFailure(null)
    setBusy(b => ({ ...b, [rule.id]: action }))
    putJSON(`/api/v1/rules/${encodeURIComponent(rule.id)}/action`, { action }).then(
      () => setTick(t => t + 1),
      e => { setBusy(b => { const n = { ...b }; delete n[rule.id]; return n }); setFailure(`${rule.id}: ${switchErrors[e.status] || e.message}`) })
  }
  // Turning protection off asks first; turning it on does not.
  const onSwitch = (rule, action) => action === 'disabled' ? setAsking(rule) : apply(rule, action)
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
  const rows = all.filter(r => (!term || r.id.toLowerCase().includes(term)) && (!category || r.category === category) &&
    (!wanted || matchState(r, wanted)) && (!hits || (hits === '1') === (r.count > 0)))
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
  const headers = [['id', 'Правило'], ['category', 'Категория'], ['state', 'Состояние'], ['origin', 'Источник', 'Откуда взято правило'],
    ['count', 'Срабатываний', '', true], ['last', 'Последнее', 'Время последнего срабатывания']]
  return html`<section class="pane list-pane rules-pane">
    <div class="toolbar head">
      <h1 class="toolbar-title">Правила</h1>
      ${rules.data && html`<${Summary} rules=${all}/>`}
      <span class="spacer"></span>
      ${rules.data && html`<span class=${'chip mode' + (control ? ' write' : '')} title=${control ? 'rules.console: write — правила можно включать и выключать прямо здесь' : lockedTitle}>
        ${control ? 'Переключение разрешено' : 'Только просмотр'}</span>`}
      <button type="button" class="btn" onClick=${() => setTick(t => t + 1)} disabled=${rules.loading} title="Загрузить свежие счётчики">Обновить</button>
      ${control && html`<a class="btn primary" href="#/rule-editor">Новое правило</a>`}
    </div>
    ${query.get('saved') && html`<div class="notice ok switch-error" role="status"><span>Правило <code>${query.get('saved')}</code> сохранено и применено.</span>
      <button type="button" class="link" onClick=${() => setRuleQuery(query, { saved: '' })}>Скрыть</button></div>`}
    ${rules.data && html`<${RuleFilters} query=${query} rules=${all} search=${search}/>`}
    ${asking && html`<${ConfirmBar} rule=${asking} onYes=${() => apply(asking, 'disabled')} onNo=${() => setAsking(null)}/>`}
    ${failure && html`<div class="notice danger switch-error" role="alert">${failure}<button type="button" class="link" onClick=${() => setFailure(null)}>Скрыть</button></div>`}
    ${rules.error ? html`<${Notice} tone="danger">${rules.error}<//>` : !rules.data ? html`<${Loading}/>` : html`
    <div class="table-scroll">
      <table class="grid rules">
        <colgroup><col class="c-id"/><col class="c-cat"/><col class="c-state"/><col class="c-origin"/><col class="c-count"/><col class="c-last"/><col class="c-links"/></colgroup>
        <thead><tr>
          ${headers.map(([id, label, title, num]) => html`<${SortHeader} key=${id} id=${id} label=${label} title=${title} num=${num} query=${query}/>`)}
          <th scope="col">Ссылки</th>
        </tr></thead>
        <tbody>${shown.map(r => {
          const [label, tone] = states[state(r)]
          const t = r.last_seen && formatTime(r.last_seen)
          return html`<tr key=${r.id} class=${'rule' + (r.count > 0 ? '' : ' idle')} data-rule=${r.id}>
          <th scope="row" class="mono truncate" title=${r.id}>
            ${r.revision ? html`<a href=${href(['rules', r.id, 'versions', r.revision])} title="Открыть YAML правила"><${Highlight} text=${r.id} term=${term}/></a>` : html`<${Highlight} text=${r.id} term=${term}/>`}
          </th>
          <td>${r.category ? html`<span class=${'badge ' + (r.category === 'SECRETS' ? 'danger' : 'info')}>${categories[r.category] || r.category}</span>` : '—'}</td>
          <td>${r.active ? html`<${RuleSwitch} rule=${r} busy=${busy[r.id]} locked=${!control} onSwitch=${onSwitch}/>`
            : html`<span class=${'badge ' + tone} title=${stateTitles[state(r)]}>${label}</span>`}</td>
          <td class="muted truncate" title=${originTitles[r.origin] || r.origin || ''}>${origins[r.origin] || r.origin || '—'}</td>
          <td class="num">${r.count > 0 ? html`<span class="bar" aria-hidden="true"><span style=${{ width: Math.max(4, Math.round(r.count / peak * 100)) + '%' }}></span></span><span class="count">${formatCount(r.count)}</span>` : html`<span class="muted">0</span>`}</td>
          <td>${t ? html`<span class="time">${t.time}</span> <span class="muted small">${t.date}</span>` : html`<span class="muted">—</span>`}</td>
          <td class="links">
            ${r.count > 0 && html`<a href=${href(['rules', r.id, 'hits'])}>Все</a>`}
            ${r.last_hit && html`<a href=${href(['flows', r.last_flow, 'findings', r.last_hit], { rule: r.id })} title="Открыть последнее срабатывание">Последнее</a>`}
            ${r.revision && html`<a href=${href(['rules', r.id, 'versions', r.revision])}>YAML</a>`}
            ${control && r.active && html`<a href=${href(['rule-editor', r.id])}>Изменить</a>`}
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
  const list = useCursorList(`/api/v1/rules/${encodeURIComponent(rule)}/hits?limit=${size}`)
  return html`
    <div class="toolbar"><h2 class="toolbar-title">Срабатывания правила <code>${rule}</code></h2><span class="spacer"></span>
      <a class="btn" href="#/rules">Все правила</a></div>
    <div class="table-scroll">
      <table class="grid compact">
        <thead><tr><th>Обмен</th><th>Тип</th><th>Направление</th><th>Подмена</th><th>Поле</th></tr></thead>
        <tbody>${list.items.map(h => {
          const link = href(['flows', h.flow_id, 'findings', h.id], query)
          return html`<tr key=${h.flow_id + h.id} class=${h.flow_id === selected ? 'selected' : ''} onClick=${() => { location.hash = link }}>
            <td><a class="mono" href=${link} onClick=${e => e.stopPropagation()}>${h.flow_id.slice(0, 8)}</a></td>
            <td>${h.type}</td><td>${h.direction === 'response' ? 'Ответ' : 'Запрос'}</td>
            <td><span class="ph">${h.replacement || '—'}</span></td><td class="mono truncate">${h.path || '—'}</td></tr>`
        })}</tbody>
      </table>
      ${list.loading && !list.items.length && html`<${Loading}/>`}
      ${!list.loading && !list.error && !list.items.length && html`<${Notice}>Срабатываний нет.<//>`}
      <${MoreButton} list=${list} size=${size}/>
    </div>`
}

export function RuleVersion({ rule, revision, control }) {
  const v = useFetch(`/api/v1/rules/${encodeURIComponent(rule)}/versions/${encodeURIComponent(revision || '')}`)
  return html`<section class="page">
    <a class="back" href="#/rules">← Все правила</a>
    <div class="editor-head"><h1>Правило <code>${rule}</code></h1><span class="spacer"></span>
      ${control && html`<a class="btn" href=${href(['rule-editor'], { from: rule })} title="Новое правило проекта на основе этого">Копировать</a>
        <a class="btn primary" href=${href(['rule-editor', rule])}>Изменить</a>`}</div>
    <p class="muted">Версия каталога ${revision}</p>
    ${v.error ? html`<${Notice} tone="danger">${v.error}<//>` : !v.data ? html`<${Loading}/>` : html`<pre class="code">${v.data.yaml}</pre>`}
  </section>`
}
