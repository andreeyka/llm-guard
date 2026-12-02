// Rule history: every change of the running catalog, with a diff and a way
// to bring an earlier version back through the console editor's save.
import { useState } from './vendor/preact-htm.js'
import { api, html, href, useFetch, sendJSON, formatTime, formatCount, formatExpiry, ReasonField, Notice, Loading } from './lib.js'

const triggers = {
  startup: ['Запуск', 'Изменилось, пока сервер был остановлен'], signal: ['SIGHUP', 'Перечитано по сигналу'],
  watch: ['Файл', 'Файл изменён на диске и подхвачен автоматически'], manual: ['Перечитано', 'Кнопка «Перечитать» в консоли'],
  pack: ['Набор', 'Изменена установленная версия набора'], remote: ['Общий источник', 'Применены правила из общего источника'],
  promote: ['Перенос', 'Изменения консоли перенесены в файл проекта'],
  console: ['Консоль', 'Изменено в консоли'], expiry: ['Срок истёк', 'Время временного переключения закончилось'],
}
const changes = { bundle: ['Смена версии', 'accent'], added: ['Добавлено', 'ok'], changed: ['Изменено', 'accent'], removed: ['Удалено', 'danger'] }

// Strip unchanged ends before allocating the LCS table for a catalog edit.
export function diffLines(a, b) {
  const before = a ? a.replace(/\n$/, '').split('\n') : [], after = b ? b.replace(/\n$/, '').split('\n') : []
  let start = 0, end = 0
  const shared = Math.min(before.length, after.length)
  while (start < shared && before[start] === after[start]) start++
  while (end < shared - start && before[before.length - 1 - end] === after[after.length - 1 - end]) end++
  const x = before.slice(start, before.length - end), y = after.slice(start, after.length - end)
  const prefix = before.slice(0, start).map(line => [' ', line])
  const suffix = before.slice(before.length - end).map(line => [' ', line])
  const n = x.length, m = y.length
  // A wholesale replacement of a large list still gets a bounded diff.
  if (n * m > 2_000_000) return prefix.concat(x.map(line => ['-', line]), y.map(line => ['+', line]), suffix)
  const t = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1))
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) t[i][j] = x[i] === y[j] ? t[i + 1][j + 1] + 1 : Math.max(t[i + 1][j], t[i][j + 1])
  const out = prefix
  let i = 0, j = 0
  while (i < n || j < m) {
    if (i < n && j < m && x[i] === y[j]) { out.push([' ', x[i]]); i++; j++ }
    // Removed lines go before added ones, as in a unified diff.
    else if (i < n && (j >= m || t[i + 1][j] >= t[i][j + 1])) out.push(['-', x[i++]])
    else out.push(['+', y[j++]])
  }
  return out.concat(suffix)
}

function Diff({ before, after }) {
  const lines = diffLines(before, after)
  return html`<pre class="code diff">${lines.map(([op, text]) => html`<span class=${op === '+' ? 'add' : op === '-' ? 'del' : 'same'}>${op} ${text}\n</span>`)}</pre>`
}

function Event({ e, control, active }) {
  const [open, setOpen] = useState(false)
  const [state, setState] = useState({})
  const [reason, setReason] = useState('')
  const [label, tone] = changes[e.change] || [e.change, 'muted']
  const [trigger, why] = triggers[e.trigger] || [e.trigger, '']
  const t = formatTime(e.at)
  // Restoring writes the old version as the console layer, as a save in the editor does.
  const restore = () => {
    setState({ busy: true })
    sendJSON('PUT', api(`rule?rule=${encodeURIComponent(e.rule)}`), { source: e.before, create: !active, reason: reason.trim() || undefined }).then(
      () => setState({ done: true }),
      err => setState({ error: err.data?.error ? `${err.data.error.message}${err.data.error.field ? ` (${err.data.error.field})` : ''}` : err.message }))
  }
  return html`<li class="history-item">
    <button type="button" class="history-row" aria-expanded=${open} onClick=${() => setOpen(!open)}>
      <span class="time">${t.time}</span><span class="muted small">${t.date}</span>
      <span class=${'badge ' + tone}>${label}</span>
      <code class="rule-id">${e.target === 'bundle' ? 'Набор правил' : e.target === 'exceptions' ? 'Исключения' : e.rule}</code>
      <span class="chip" title=${why}>${trigger}</span>
      <span class="muted small mono">${e.target === 'bundle' ? e.before : e.before_version || '∅'} → ${e.target === 'bundle' ? e.after : e.after_version || '∅'}</span>
      ${e.actor && html`<span class="audit-text small">Автор: ${e.actor}</span>`}
      ${e.reason && html`<span class="audit-text muted small">Причина: ${e.reason}</span>`}
    </button>
    ${open && html`<div class="history-body">
      ${e.before_expires !== e.after_expires && html`<p class="small">Срок переключения: ${e.before_expires ? 'до ' + formatExpiry(e.before_expires) : 'без срока'} → ${e.after_expires ? 'до ' + formatExpiry(e.after_expires) : 'без срока'}</p>`}
      <${Diff} before=${e.before} after=${e.after}/>
      <div class="history-actions">
        ${e.target === 'bundle' ? html`<a href="#/rule-packs">Открыть наборы правил</a>` : e.target === 'exceptions' ? html`<a href="#/exceptions">Открыть исключения</a>`
          : html`<a href=${href(['rule-history'], { rule: e.rule })}>Вся история правила</a>`}
        ${active && html`<a href=${href(['rule-editor', e.rule])}>Открыть в редакторе</a>`}
        <span class="spacer"></span>
        ${control && !e.target && e.before && !state.done && html`<${ReasonField} label="Комментарий к восстановлению" value=${reason} onChange=${setReason}/>
          <button type="button" class="btn" disabled=${state.busy} onClick=${restore}
          title="Сохранить версию до этого изменения в консоли">${active ? 'Вернуть версию до изменения' : 'Восстановить правило'}</button>`}
        ${state.done && html`<span class="badge ok">Восстановлено</span>`}
      </div>
      ${state.error && html`<${Notice} tone="danger">${state.error}<//>`}
    </div>`}
  </li>`
}

export function RuleHistory({ query, control }) {
  const rule = query.get('rule') || ''
  const [pages, setPages] = useState([{ before: 0, total: 0 }])
  const [filter, setFilter] = useState(rule)
  const active = useFetch(api('rules'))
  const ids = new Set((active.data || []).filter(r => r.active).map(r => r.id))
  return html`<section class="page history-page">
    <a class="back" href="#/rules">← Все правила</a>
    <div class="editor-head"><h1>${rule ? html`История правила <code>${rule}</code>` : 'История изменений правил'}</h1><span class="spacer"></span>
      <form class="inline" onSubmit=${e => { e.preventDefault(); location.hash = href(['rule-history'], { rule: filter.trim() }) }}>
        <input type="search" placeholder="ID правила" value=${filter} onInput=${e => setFilter(e.target.value)} aria-label="ID правила"/>
        <button class="btn" type="submit">Показать</button>
        ${rule && html`<a class="btn" href="#/rule-history">Все правила</a>`}
      </form></div>
    <p class="muted">Каждая смена каталога: правка в консоли, смена версии набора, обновление общего источника или загрузка файлов.</p>
    ${pages.map(({ before, total }, i) => html`<${HistoryPage} key=${before} rule=${rule} before=${before}
      control=${control} ids=${ids} total=${total} last=${i === pages.length - 1} onNext=${(next, count) => setPages(p => [...p, { before: next, total: total + count }])}/>`)}
  </section>`
}

function HistoryPage({ rule, before, onNext, last, control, ids, total }) {
  const page = useFetch(api(`rule-history?limit=50${rule ? '&rule=' + encodeURIComponent(rule) : ''}${before ? '&before=' + before : ''}`))
  const items = page.data?.items || []
  const since = !before && page.data?.since && formatTime(page.data.since)
  if (page.error) return html`<${Notice} tone="danger">${page.error}<//>`
  if (!page.data) return html`<${Loading}/>`
  return html`
    ${since && since.time !== '—' && html`<p class="muted">История ведётся с ${since.time} ${since.date}.</p>`}
    ${!before && !items.length ? html`<${Notice}>Изменений пока не было.<//>`
      : html`<ul class="history">${items.map(e => html`<${Event} key=${e.seq} e=${e} control=${control} active=${ids.has(e.rule)}/>`)}</ul>
        ${last && (page.data.next ? html`<button type="button" class="btn" onClick=${() => onNext(page.data.next, items.length)}>Показать ещё</button>`
          : html`<p class="list-end">Это все записи${total + items.length ? `: ${formatCount(total + items.length)}` : ''}.</p>`)}`}
  `
}
