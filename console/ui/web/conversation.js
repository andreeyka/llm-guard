import { useEffect, useRef, useState } from './vendor/preact-htm.js'
import { api, html, getJSON, formatBytes, formatCount, Masked, replacements, Notice, Loading } from './lib.js'

const batch = 10
const collapseAt = 1600
const roles = { system: 'Система', developer: 'Разработчик', user: 'Пользователь', assistant: 'Ассистент', tool: 'Инструмент', function: 'Инструмент' }
const kinds = { tool_call: 'Вызов инструмента', tool_result: 'Результат инструмента', reasoning: 'Рассуждение', media: 'Вложение', other: 'Элемент' }

function LongText({ text, mono, hits }) {
  const [open, setOpen] = useState(false)
  const long = text.length > collapseAt
  const shown = long && !open ? text.slice(0, collapseAt) : text
  return html`<div class=${mono ? 'text mono' : 'text'}><${Masked} text=${shown} hits=${hits}/>${long && !open && '…'}</div>
    ${long && html`<button type="button" class="link" onClick=${() => setOpen(!open)}>
      ${open ? 'Свернуть' : `Показать полностью (${formatBytes(new TextEncoder().encode(text).length)})`}</button>`}`
}

function PartView({ part, hits }) {
  if (part.kind === 'text') return html`<${LongText} text=${part.text} hits=${hits}/>`
  const title = kinds[part.kind] || part.kind
  if (part.kind === 'media') return html`<p class="part-note">${title}${part.name ? ': ' + part.name : ''}</p>`
  return html`<details class=${'part ' + part.kind} open=${part.kind === 'tool_call' && part.text.length < 400}>
    <summary>${title}${part.name && html` · <code>${part.name}</code>`}<span class="muted small"> ${formatBytes(part.text.length)}</span></summary>
    <${LongText} text=${part.text} mono=${part.kind !== 'reasoning'} hits=${hits}/>
  </details>`
}

function MessageView({ m, hits }) {
  return html`<article class=${'msg role-' + m.role} aria-label=${'Сообщение ' + (m.index + 1)}>
    <header><span class="role">${roles[m.role] || m.role}</span><span class="muted small">#${m.index + 1}</span></header>
    ${m.parts.map((p, i) => html`<${PartView} key=${i} part=${p} hits=${hits}/>`)}
  </article>`
}

// Conversation shows the latest turns of a request and loads earlier ones on
// demand, so a long dialog never renders all its messages at once.
export function Conversation({ flow }) {
  const sources = ['sent_request', 'original_request'].filter(k => flow.bodies[k]?.available)
  const [source, setSource] = useState(sources[0])
  const [state, setState] = useState(null)
  const ctl = useRef(null)
  const base = api(`flow-conversation?flow=${encodeURIComponent(flow.id)}&kind=${source}&limit=${batch}`)
  const load = (before) => {
    ctl.current?.abort()
    const c = ctl.current = new AbortController()
    setState(s => ({ ...(before == null ? {} : s), loading: true }))
    getJSON(base + (before == null ? '' : '&before=' + before), c.signal).then(
      page => c.signal.aborted || setState(s => ({ ...page, messages: before == null ? page.messages : [...page.messages, ...s.messages] })),
      err => c.signal.aborted || setState(s => ({ ...s, loading: false, error: err.message })))
  }
  useEffect(() => { if (source) load(); return () => ctl.current?.abort() }, [base])
  if (!sources.length) return html`<${Notice}>Текст запроса не сохранён.<//>`
  const s = state
  const hits = replacements(flow, source)
  return html`<div class="conversation">
    <div class="body-tools">
      ${sources.length > 1 && html`<div class="segmented" role="group" aria-label="Версия запроса">
        ${sources.map(k => html`<button type="button" aria-pressed=${k === source} onClick=${() => setSource(k)}>${k === 'sent_request' ? 'Отправлено провайдеру' : 'Исходный'}</button>`)}
      </div>`}
      ${s?.total > 0 && html`<span class="muted">Сообщений: ${formatCount(s.total)}</span>`}
    </div>
    ${!s || (s.loading && !s.messages) ? html`<${Loading}/>` : s.error ? html`<${Notice} tone="danger">${s.error}<//>` : html`
      ${!s.parsed && html`<${Notice}>Формат тела не распознан как диалог. Откройте вкладку «Запрос».<//>`}
      ${s.truncated && html`<${Notice} tone="warn" role="note">Тело усечено при записи в журнал: показаны сообщения до места обрезки.<//>`}
      ${s.parsed && !s.complete && !s.truncated && html`<${Notice} tone="warn" role="note">Показана часть диалога: превышен лимит отображения или тело не разобрано полностью.<//>`}
      ${s.start > 0 && html`<div class="more top"><button type="button" class="btn" disabled=${s.loading} onClick=${() => load(s.start)}>
        ${s.loading ? 'Загрузка…' : `Показать ещё ${Math.min(batch, s.start)} ранних`}</button><span class="muted">Ещё скрыто: ${formatCount(s.start)}</span></div>`}
      ${s.messages?.map(m => html`<${MessageView} key=${m.index} m=${m} hits=${hits}/>`)}
      ${s.parsed && s.total === 0 && html`<${Notice}>Сообщений нет.<//>`}`}
  </div>`
}
