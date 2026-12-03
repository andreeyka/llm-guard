import { useState } from './vendor/preact-htm.js'
import { html, href, useApi, can, formatCount, Notice, Loading } from './lib.js'
import { QuickException } from './exceptions.js'

const context = 240

// highlight splits a body at recorded wire ranges, including JSON escapes and
// interleaved SSE frames. Go measures bytes, JavaScript strings use UTF-16.
export function highlight(text, hit, output) {
  const single = (output ? hit.output : hit.input) || {}
  const spans = !output && hit.source_parts?.length ? hit.source_parts : [single]
  const bytes = new TextEncoder().encode(text)
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
  const parts = []
  let cursor = 0
  try {
    for (const { start, end } of spans) {
      if (!Number.isInteger(start) || !Number.isInteger(end) || start < cursor || end <= start || end > bytes.length) return null
      parts.push(decoder.decode(bytes.subarray(cursor, start)), decoder.decode(bytes.subarray(start, end)))
      cursor = end
    }
    parts.push(decoder.decode(bytes.subarray(cursor)))
    return parts
  } catch { return null }
}

// Excerpt keeps a window around the marks; the whole body is one click away.
function Excerpt({ parts }) {
  const [full, setFull] = useState(false)
  const head = parts[0], tail = parts[parts.length - 1]
  const cut = !full && (head.length > context || tail.length > context)
  const shown = parts.map((p, i) => {
    if (i % 2) return html`<mark key=${i}>${p}</mark>`
    if (full) return p
    if (i === 0 && p.length > context) return '…' + p.slice(-context)
    if (i === parts.length - 1 && p.length > context) return p.slice(0, context) + '…'
    return p
  })
  return html`<pre class="code">${shown}</pre>
    ${(cut || full) && html`<button type="button" class="link" onClick=${() => setFull(!full)}>${full ? 'Показать фрагмент' : 'Показать тело полностью'}</button>`}`
}

function Side({ flow, kind, label, hit, output }) {
  const info = flow.bodies[kind]
  const body = useApi(info?.available ? 'journal.body' : null, { flow: flow.id, kind })
  let content
  if (!info?.available) content = html`<${Notice}>Текст не сохранён.<//>`
  else if (body.error) content = html`<${Notice} tone="danger">${body.error}<//>`
  else if (!body.data) content = html`<${Loading}/>`
  else {
    const parts = highlight(body.data.body?.text ?? body.data.text ?? '', hit, output)
    content = parts ? html`<${Excerpt} parts=${parts}/>` : html`<${Notice}>Точный фрагмент недоступен.<//>`
  }
  return html`<section class="side"><h3>${label}</h3>${content}${info?.truncated && html`<p class="muted small">Тело усечено.</p>`}</section>`
}

// FoundValue renders a disclosed original or explains why it is hidden.
export function FoundValue({ hit, originalsOmitted = false }) {
  if (hit.original) return html`<code>${hit.original}</code>`
  if (originalsOmitted) return html`<span class="muted">Не сохранено</span>`
  return html`<span class="muted" title="Включите «Раскрыть значения» в тулбаре «Обменов»">Скрыто</span>`
}

// Replacement says what happened to a value: its placeholder, or why it has none.
export function Replacement({ hit }) {
  if (!hit.observed) return html`<span class="ph">${hit.replacement || '—'}</span>`
  return html`<span class="badge info" title="Правило в режиме наблюдения: значение найдено, но не замаскировано">Наблюдение</span>${hit.covered_by
    ? html` <span class="muted small" title="Значение всё равно скрыто другим правилом">скрыто ${hit.covered_by}</span>`
    : html` <span class="muted small">ушло как есть</span>`}`
}

// playgroundLink opens the rule builder with a real sample from traffic.
export function playgroundLink(hit, flow) {
  return href(['rules', 'builder'], { sample: hit.original || '', path: hit.path || '', endpoint: flow?.endpoint || '', from: hit.rule_id || '' })
}

// QuickActions are the one-click feedback loop from a finding to policy.
export function QuickActions({ hit, flow, onExclude }) {
  const exclude = can('exceptions.save'), play = can('builder.preview')
  if (!exclude && !play) return null
  return html`<span class="quick-actions" onClick=${e => e.stopPropagation()}>
    ${exclude && html`<button type="button" class="btn small" title="Добавить в исключения" onClick=${() => onExclude(hit)}>Исключить</button>`}
    ${play && html`<a class="btn small" title="Открыть в «Проверке» конструктора правил" href=${playgroundLink(hit, flow)}>В «Проверке»</a>`}
  </span>`
}

export function Findings({ flow, occurrence, query }) {
  const [excluding, setExcluding] = useState(null)
  const hits = flow.hits
  const quick = excluding && html`<${QuickException} hit=${excluding} flow=${flow} onClose=${() => setExcluding(null)}/>`
  const hit = hits.find(h => h.id === occurrence)
  if (occurrence && !hit) return html`<${Notice}>Срабатывание отсутствует.<//>`
  if (!hit) {
    if (!hits.length) return html`<${Notice}>Срабатываний нет.<//>`
    return html`${quick}${flow.hits_truncated && html`<${Notice} tone="warn" role="note">Показаны первые ${formatCount(hits.length)} срабатываний: список усечён по лимиту журнала.<//>`}
      <div class="table-scroll"><table class="grid compact">
      <thead><tr><th>Правило</th><th>Тип</th><th>Направление</th><th>Найдено</th><th>Подмена</th><th>Поле</th></tr></thead>
      <tbody>${hits.map(h => html`<tr key=${h.id} onClick=${() => { location.hash = href(['flows', flow.id, 'findings', h.id], query) }}>
        <td><a href=${href(['flows', flow.id, 'findings', h.id], query)} onClick=${e => e.stopPropagation()}>${h.rule_id}</a>
          <div><${QuickActions} hit=${h} flow=${flow} onExclude=${setExcluding}/></div></td>
        <td>${h.type}</td><td>${h.direction === 'response' ? 'Ответ' : 'Запрос'}</td>
        <td class="truncate"><${FoundValue} hit=${h} originalsOmitted=${flow.originals_omitted}/></td>
        <td><${Replacement} hit=${h}/></td><td class="mono truncate">${h.path || '—'}</td>
      </tr>`)}</tbody></table></div>`
  }
  const response = hit.direction === 'response'
  const sides = response ? [['received_response', 'Ответ провайдера'], ['client_response', 'Ответ клиенту']]
    : [['original_request', 'Исходный запрос'], ['sent_request', 'Запрос провайдеру']]
  return html`${quick}<section class="finding">
    <a class="back" href=${href(['flows', flow.id, 'findings'], query)}>← Все находки обмена</a>
    <h2>${hit.rule_id}</h2>
    <dl class="kv">
      <div><dt>Где</dt><dd>${response ? 'Ответ' : 'Запрос'} · ${hit.path || 'поле скрыто'} · ${hit.type}</dd></div>
      <div><dt>Исходное значение</dt><dd><${FoundValue} hit=${hit} originalsOmitted=${flow.originals_omitted}/></dd></div>
      <div><dt>Подмена</dt><dd><${Replacement} hit=${hit}/></dd></div>
      ${hit.frames?.length > 0 && html`<div><dt>Кадры</dt><dd>${hit.frames.join(', ')}</dd></div>`}
    </dl>
    <nav class="links">
      ${hit.source_flow_id && hit.source_id && html`<a href=${href(['flows', hit.source_flow_id, 'findings', hit.source_id], query)}>Исходное срабатывание</a>`}
      <a href=${href(['rules', hit.rule_id])}>Аналитика правила</a>
      <a href=${href(['rules', hit.rule_id, 'versions', hit.revision])}>Версия правила</a>
      <${QuickActions} hit=${hit} flow=${flow} onExclude=${setExcluding}/>
    </nav>
    ${hit.observed && html`<${Notice}>Правило работает в режиме наблюдения: значение записано в журнал, ${hit.covered_by
      ? html`а скрыто оно правилом <code>${hit.covered_by}</code>.` : 'но ушло провайдеру без изменений.'}<//>`}
    ${!flow.bodies_omitted && html`<div class="sides">${(hit.observed ? sides.slice(0, 1) : sides).map(([kind, label], i) => html`<${Side} key=${kind} flow=${flow} kind=${kind} label=${label} hit=${hit} output=${i === 1}/>`)}</div>`}
  </section>`
}
