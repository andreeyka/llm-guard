import { useEffect, useState, useRef } from './vendor/preact-htm.js'
import { html, href, parseRoute, apiGet, useApi, stored, store, formatBytes, formatDuration, formatCount, formatTime, elapsedMs, statusLabel, Status, Notice, Loading } from './lib.js'
import { reveal, setReveal, scopes } from './transport.js'

export const pageSizes = [20, 50, 100]

// useCursorList accumulates keyset pages of a read operation: the first page
// loads when op or params change, and "more" appends the next page.
export function useCursorList(op, params) {
  const url = op + '?' + JSON.stringify(params)
  const [state, setState] = useState({ url: null, items: [], next: '', loading: false })
  const ctl = useRef(null)
  const load = (cursor) => {
    ctl.current?.abort()
    const c = ctl.current = new AbortController()
    setState(s => ({ ...s, url, loading: true, error: null, ...(cursor ? {} : { items: s.url === url ? s.items : [] }) }))
    apiGet(op, cursor ? { ...params, cursor } : params, c.signal).then(
      page => c.signal.aborted || setState(s => ({ url, items: cursor ? [...s.items, ...page.items] : page.items, next: page.next || '', loading: false })),
      err => c.signal.aborted || setState(s => ({ ...s, loading: false, error: err.message })))
  }
  useEffect(() => { load(''); return () => ctl.current?.abort() }, [url])
  return { ...state, more: () => load(state.next), refresh: () => load('') }
}

export function MoreButton({ list, size }) {
  if (list.error) return html`<${Notice} tone="danger">${list.error}<//>`
  if (!list.next) return list.items.length ? html`<p class="list-end">Показаны все записи: ${formatCount(list.items.length)}</p>` : null
  return html`<div class="more"><button type="button" class="btn" onClick=${list.more} disabled=${list.loading}>
    ${list.loading ? 'Загрузка…' : `Показать ещё ${size}`}</button>
    <span class="muted">Загружено: ${formatCount(list.items.length)}</span></div>`
}

function setQuery(query, key, value) {
  const q = new URLSearchParams(query)
  value ? q.set(key, value) : q.delete(key)
  const { parts } = parseRoute()
  location.hash = href(parts.length ? parts : ['flows'], q)
}

function Filters({ query, size, setSize, onRefresh, loading }) {
  const facets = useApi('journal.facets')
  const f = facets.data || { endpoints: [], statuses: [] }
  return html`<div class="toolbar" role="search">
    <label><span>Статус</span>
      <select value=${query.get('status') || ''} onChange=${e => setQuery(query, 'status', e.target.value)}>
        <option value="">Все</option>
        ${f.statuses.map(s => html`<option value=${s}>${statusLabel(s)}</option>`)}
      </select></label>
    <label><span>Эндпоинт</span>
      <select value=${query.get('endpoint') || ''} onChange=${e => setQuery(query, 'endpoint', e.target.value)}>
        <option value="">Все</option>
        ${f.endpoints.map(s => html`<option value=${s}>${s}</option>`)}
      </select></label>
    <label class="check"><input type="checkbox" checked=${query.get('findings') === '1'} onChange=${e => setQuery(query, 'findings', e.target.checked ? '1' : '')}/><span>Только с находками</span></label>
    ${scopes().includes('reveal') && html`<label class="check" title="Показывать исходные значения и переписку (если сохранены в журнале)">
      <input type="checkbox" checked=${reveal} onChange=${e => setReveal(e.currentTarget.checked)}/><span>Раскрыть значения</span></label>`}
    <label><span>На странице</span>
      <select value=${size} onChange=${e => setSize(Number(e.target.value))}>
        ${pageSizes.map(n => html`<option value=${n}>${n}</option>`)}
      </select></label>
    <button type="button" class="btn" onClick=${onRefresh} disabled=${loading} title="Загрузить свежие записи">Обновить</button>
  </div>`
}

export function FlowList({ query, selected }) {
  const [size, setSizeState] = useState(() => pageSizes.includes(Number(stored('page-size'))) ? Number(stored('page-size')) : 20)
  const setSize = n => { store('page-size', n); setSizeState(n) }
  const params = { limit: size }
  for (const k of ['status', 'endpoint', 'findings']) if (query.get(k)) params[k] = query.get(k)
  const list = useCursorList('journal.flows', params)
  const filtered = ['status', 'endpoint', 'findings'].some(k => query.get(k))
  return html`
    <${Filters} query=${query} size=${size} setSize=${setSize} onRefresh=${list.refresh} loading=${list.loading}/>
    <div class="table-scroll">
      <table class="grid flows">
        <thead><tr>
          <th>Время</th><th>Эндпоинт</th><th>Путь</th><th class="num">Размер запроса</th>
          <th class="num">Обработка PII</th><th class="num">Найдено PII</th><th>Статус</th><th class="num">Весь обмен</th>
        </tr></thead>
        <tbody>${list.items.map(row => {
          const link = href(['flows', row.id], query)
          const t = formatTime(row.finished)
          return html`<tr key=${row.id} class=${row.id === selected ? 'selected' : row.status === 'blocked' || row.partial ? 'attention' : ''}
              onClick=${() => { location.hash = link }}>
            <td><a href=${link} onClick=${e => e.stopPropagation()}><span class="time">${t.time}</span></a> <span class="muted small">${t.date}</span></td>
            <td><span class="endpoint">${row.endpoint || '—'}</span>${row.format && html`<span class="muted small block">${row.format}</span>`}</td>
            <td class="mono truncate" title=${row.path}>${row.method} ${row.path}</td>
            <td class="num">${formatBytes(row.request_body_bytes)}</td>
            <td class="num">${formatDuration(row.timing?.processing_ns)}</td>
            <td class="num">${row.request_findings > 0 ? html`<span class="count">${formatCount(row.request_findings)}</span>` : formatCount(row.request_findings)}${row.observed_findings > 0 &&
              html`<span class="muted small block" title="Нашли правила в режиме наблюдения; не маскировалось">+${formatCount(row.observed_findings)} набл.</span>`}</td>
            <td><${Status} status=${row.status} partial=${row.partial}/></td>
            <td class="num">${elapsedMs(row)}</td>
          </tr>`
        })}</tbody>
      </table>
      ${list.loading && !list.items.length && html`<${Loading}/>`}
      ${!list.loading && !list.error && !list.items.length && html`<${Notice}>${filtered ? 'Под фильтр ничего не попало.' : 'Обменов нет.'}<//>`}
      <${MoreButton} list=${list} size=${size}/>
    </div>`
}
