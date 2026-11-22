import { html, href, useFetch, formatCount, formatTime, Notice, Loading } from './lib.js'
import { useCursorList, MoreButton } from './flows.js'

export function RuleList() {
  const rules = useFetch('/api/v1/rules')
  return html`<section class="page">
    <h1>Правила</h1>
    ${rules.error ? html`<${Notice} tone="danger">${rules.error}<//>` : !rules.data ? html`<${Loading}/>`
      : !rules.data.length ? html`<${Notice}>Срабатываний нет.<//>` : html`
      <div class="table-scroll"><table class="grid">
        <thead><tr><th>Правило</th><th class="num">Срабатываний</th><th>Ссылки</th></tr></thead>
        <tbody>${rules.data.map(r => html`<tr key=${r.id} class="rule" data-rule=${r.id}>
          <th scope="row" class="mono">${r.id}</th>
          <td class="num">${r.count > 0 ? html`<span class="count">${formatCount(r.count)}</span>` : '0'}</td>
          <td class="links">
            ${r.count > 0 && html`<a href=${href(['rules', r.id, 'hits'])}>Все срабатывания</a>`}
            ${r.last_hit && html`<a href=${href(['flows', r.last_flow, 'findings', r.last_hit], { rule: r.id })}>Последнее срабатывание</a>`}
            ${r.revision && html`<a href=${href(['rules', r.id, 'versions', r.revision])}>YAML правила</a>`}
          </td></tr>`)}</tbody>
      </table></div>`}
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

export function RuleVersion({ rule, revision }) {
  const v = useFetch(`/api/v1/rules/${encodeURIComponent(rule)}/versions/${encodeURIComponent(revision || '')}`)
  return html`<section class="page">
    <a class="back" href="#/rules">← Все правила</a>
    <h1>Правило <code>${rule}</code></h1>
    <p class="muted">Версия каталога ${revision}</p>
    ${v.error ? html`<${Notice} tone="danger">${v.error}<//>` : !v.data ? html`<${Loading}/>` : html`<pre class="code">${v.data.yaml}</pre>`}
  </section>`
}
