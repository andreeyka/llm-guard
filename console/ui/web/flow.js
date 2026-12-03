import { useState } from './vendor/preact-htm.js'
import { html, href, useApi, formatBytes, formatDuration, formatCount, formatTime, elapsedMs, statusLabel, reasonLabel, Status, Masked, replacements, Notice, Loading } from './lib.js'
import { Conversation } from './conversation.js'
import { Findings } from './findings.js'

const bodyLabels = {
  original_request: 'Исходный запрос', sent_request: 'Запрос провайдеру',
  received_response: 'Ответ провайдера', client_response: 'Ответ клиенту',
}

function pretty(text) {
  const t = text.trimStart()
  if (t[0] !== '{' && t[0] !== '[') return null
  try { return JSON.stringify(JSON.parse(text), null, 2) } catch { return null }
}

// RawBody loads one stored body only when its section is opened.
function RawBody({ id, kind, info, hits }) {
  const [open, setOpen] = useState(true)
  const [formatted, setFormatted] = useState(true)
  const body = useApi(open && info?.available ? 'journal.body' : null, { flow: id, kind })
  const text = body.data?.body?.text ?? body.data?.text ?? ''
  const nice = formatted && body.data ? pretty(text) : null
  return html`<details class="body" open=${open} onToggle=${e => setOpen(e.currentTarget.open)}>
    <summary><span>${bodyLabels[kind]}</span>
      <span class="muted small">${info?.available ? formatBytes(info.bytes) : info?.omission_reason === 'reveal_required' ? 'скрыт' : 'не сохранён'}${info?.truncated ? ' · усечён' : ''}</span>
    </summary>
    ${!info?.available ? html`<${Notice}>${info?.omission_reason === 'reveal_required' ? 'Раскрытие значений выключено.' : 'Текст не сохранён.'}<//>`
      : body.error ? html`<${Notice} tone="danger">${body.error}<//>`
      : !body.data ? html`<${Loading}/>`
      : html`
        <div class="body-tools">
          ${pretty(text) !== null && html`<label class="check"><input type="checkbox" checked=${formatted} onChange=${e => setFormatted(e.target.checked)}/><span>Форматировать JSON</span></label>`}
          ${info.truncated && html`<span class="badge warn">Тело усечено</span>`}
        </div>
        <pre class="code"><${Masked} text=${nice ?? text} hits=${hits}/></pre>`}
  </details>`
}

function Metrics({ flow }) {
  return html`<dl class="metrics">
    <div class="request-size"><dt>Размер запроса до маскирования</dt><dd>${flow.request_body_bytes == null ? 'Неизвестен' : formatBytes(flow.request_body_bytes, true)}</dd></div>
    <div class="request-processing"><dt>Обработка PII</dt><dd>${formatDuration(flow.timing?.processing_ns)}</dd></div>
    <div class="request-findings"><dt>Найдено элементов PII</dt><dd>${formatCount(flow.request_findings)}</dd></div>
    ${flow.observed_findings != null && html`<div class="observed-findings" title="Правила в режиме наблюдения: найдено, но не замаскировано">
      <dt>Наблюдение</dt><dd>${flow.coverage?.observe_skipped ? 'не выполнено' : formatCount(flow.observed_findings)}</dd></div>`}
    <div><dt>Весь обмен</dt><dd>${elapsedMs(flow)}</dd></div>
  </dl>`
}

function Details({ flow }) {
  const t = formatTime(flow.finished)
  const rows = [['Эндпоинт', flow.endpoint], ['Формат', flow.format], ['Метод', flow.method], ['Путь', flow.path],
    ['Статус', statusLabel(flow.status)], ['Причина', reasonLabel(flow.reason)], ...(flow.mode ? [['Режим', flow.mode]] : []), ['Версия правил', flow.revision],
    ['Завершён', t.date + ' ' + t.time], ['ID', flow.id]]
  return html`<dl class="kv">${rows.filter(([, v]) => v).map(([k, v]) => html`<div><dt>${k}</dt><dd>${v}</dd></div>`)}</dl>`
}

// bodiesOf indexes the stored captures of a flow by kind.
export const bodiesOf = f => Object.fromEntries((f.captures || []).map(c => [c.kind, c]))

export function FlowCard({ id, tab, detail, query }) {
  const raw = useApi('journal.flow', { flow: id })
  const flow = raw.data ? { ...raw, data: { ...raw.data, hits: raw.data.hits || [], bodies: bodiesOf(raw.data) } } : raw
  const rule = query.get('rule')
  const close = href(['flows'], query)
  const f = flow.data
  const activeTab = tab || (f?.status === 'dropped' ? 'detail' : f?.bodies_omitted && f?.hits.length ? 'findings' : 'conversation')
  const tabs = [['conversation', 'Диалог'], ['request', 'Запрос'], ['response', 'Ответ'],
    ['findings', 'Находки' + (f?.hits.length ? ` (${f.hits.length})` : '')], ['detail', 'Сведения']]
  return html`<aside class="pane card" aria-label="Карточка обмена">
    <div class="card-head">
      <a class="back" href=${close}>${rule ? '← К срабатываниям правила' : '← К списку обменов'}</a>
      ${f && html`
        <h1><span class="method">${f.method}</span> <span class="mono">${f.path || f.endpoint}</span></h1>
        <div class="card-sub"><${Status} status=${f.status} partial=${f.partial}/><span class="muted">${f.endpoint}${f.format ? ' · ' + f.format : ''}</span></div>
        <nav class="tabs sub" aria-label="Разделы обмена">
          ${tabs.map(([t, label]) => html`<a href=${href(['flows', id, t], query)} aria-current=${activeTab === t ? 'page' : null}>${label}</a>`)}
        </nav>`}
    </div>
    <div class="card-body">
      ${flow.error ? html`<${Notice} tone="danger">${flow.error}<//>` : !f ? html`<${Loading}/>` : html`
        <${Metrics} flow=${f}/>
        ${f.partial && html`<${Notice} tone="warn" role="note">Поток получен не полностью<//>`}
        ${f.status === 'dropped'
          ? html`<${Notice} role="note">Запрос телеметрии погашен локально (200 OK): наружу ничего не отправлялось, тело запроса не сохраняется.<//>`
          : f.bodies_omitted && html`<${Notice} role="note">Тексты обменов не сохраняются: журнал работает в режиме только метаданных.<//>`}
        ${activeTab === 'conversation' && html`<${Conversation} flow=${f}/>`}
        ${activeTab === 'request' && ['original_request', 'sent_request'].map(k => html`<${RawBody} key=${k} id=${id} kind=${k} info=${f.bodies[k]} hits=${replacements(f, k)}/>`)}
        ${activeTab === 'response' && ['received_response', 'client_response'].map(k => html`<${RawBody} key=${k} id=${id} kind=${k} info=${f.bodies[k]} hits=${replacements(f, k)}/>`)}
        ${activeTab === 'findings' && html`<${Findings} flow=${f} occurrence=${detail} query=${query}/>`}
        ${activeTab === 'detail' && html`<${Details} flow=${f}/>`}`}
    </div>
  </aside>`
}
