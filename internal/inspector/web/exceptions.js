import { useState } from './vendor/preact-htm.js'
import { html, useFetch, sendJSON, ReasonField, Notice, Loading } from './lib.js'

export const changeException = (method, exception, reason) =>
  sendJSON(method, '/api/v1/exceptions', { exception, reason: reason.trim() || undefined })

export function changeError(err) {
  const p = err.data?.error
  return p ? [p.message, p.field].filter(Boolean).join(' · ') : err.message
}

const empty = { kind: 'value', selector: '', types: '', rules: '', note: '' }
const ids = text => [...new Set(text.split(',').map(s => s.trim()).filter(Boolean))]

function AddException({ onSaved }) {
  const [draft, setDraft] = useState(empty)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const set = (key, value) => setDraft(prev => ({ ...prev, [key]: value }))
  const submit = async e => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await changeException('POST', { [draft.kind]: draft.selector, note: draft.note.trim(),
        types: ids(draft.types), rules: ids(draft.rules) }, reason)
      setDraft(empty)
      setReason('')
      onSaved('Исключение добавлено.')
    } catch (e) { setError(changeError(e)) }
    finally { setBusy(false) }
  }
  return html`<details class="form-section"><summary>Добавить исключение</summary>
    <form class="rule-form" onSubmit=${submit}>
      <div class="form-grid">
        <label class="field"><span class="field-label">Совпадение</span>
          <select value=${draft.kind} onChange=${e => set('kind', e.target.value)}>
            <option value="value">Точное значение</option><option value="pattern">Регулярное выражение RE2</option>
          </select></label>
        <label class="field"><span class="field-label">${draft.kind === 'value' ? 'Значение' : 'Выражение RE2'}</span>
          <input required value=${draft.selector} onInput=${e => set('selector', e.target.value)}/></label>
        <label class="field"><span class="field-label">Типы значений через запятую</span>
          <input placeholder="Все типы" value=${draft.types} onInput=${e => set('types', e.target.value)}/></label>
        <label class="field"><span class="field-label">ID правил через запятую</span>
          <input placeholder="Все правила" value=${draft.rules} onInput=${e => set('rules', e.target.value)}/></label>
        <label class="field"><span class="field-label">Заметка</span>
          <input placeholder="Для чего нужно исключение" value=${draft.note} onInput=${e => set('note', e.target.value)}/></label>
        <${ReasonField} value=${reason} onChange=${setReason} label="Комментарий к изменению"/>
      </div>
      ${error && html`<${Notice} tone="danger">${error}<//>`}
      <p><button class="btn primary" disabled=${busy} type="submit">Сохранить исключение</button></p>
    </form></details>`
}

function ExceptionRow({ entry, control, onSaved }) {
  const [confirm, setConfirm] = useState(false)
  const [reason, setReason] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const { console: owned, ...exception } = entry
  const remove = async () => {
    setBusy(true)
    try {
      await changeException('DELETE', exception, reason)
      onSaved('Исключение удалено.')
    } catch (e) { setError(changeError(e)) }
    finally { setBusy(false) }
  }
  return html`<tr><td class="value-cell"><code>${entry.value || entry.pattern}</code><div class="small muted">${entry.pattern ? 'RE2' : 'Точное значение'}</div></td>
    <td>${entry.types?.join(', ') || 'Все типы'}</td><td>${entry.rules?.join(', ') || 'Все правила'}</td>
    <td>${entry.note || '—'}</td><td>${owned ? 'Консоль' : 'Файл проекта'}</td>
    ${control && html`<td>${owned && (confirm ? html`<${ReasonField} value=${reason} onChange=${setReason}/>
      <div class="row-actions"><button class="btn small" disabled=${busy} onClick=${remove}>Подтвердить удаление</button>
        <button class="btn small" disabled=${busy} onClick=${() => { setConfirm(false); setError(''); setReason('') }}>Отмена</button></div>`
      : html`<button class="btn small" onClick=${() => setConfirm(true)}>Удалить</button>`)}
      ${error && html`<span role="alert" class="danger-text">${error}</span>`}</td>`}</tr>`
}

export function Exceptions({ control }) {
  const [tick, setTick] = useState(0)
  const [notice, setNotice] = useState('')
  const result = useFetch('/api/v1/exceptions', tick)
  const saved = msg => { setNotice(msg); setTick(n => n + 1) }
  return html`<section class="page"><a class="back" href="#/rules">← Все правила</a>
    <div class="editor-head"><h1>Исключения</h1><span class="spacer"></span><a class="btn" href="#/rule-history">История изменений</a></div>
    <p class="muted">Правила пропускают эти значения при маскировании и наблюдении.</p>
    ${control && html`<${AddException} onSaved=${saved}/>`}
    ${notice && html`<${Notice} tone="ok">${notice}<//>`}
    ${result.error ? html`<${Notice} tone="danger">${result.error}<//>` : !result.data ? html`<${Loading}/>`
      : !result.data.length ? html`<${Notice}>Общих исключений пока нет.<//>`
      : html`<div class="table-scroll"><table class="grid compact"><thead><tr><th>Совпадение</th><th>Типы</th><th>Правила</th><th>Заметка</th><th>Источник</th>${control && html`<th>Действия</th>`}</tr></thead>
        <tbody>${result.data.map((entry, i) => html`<${ExceptionRow} key=${JSON.stringify(entry) + i} entry=${entry} control=${control} onSaved=${saved}/>`)}</tbody>
      </table></div>`}
  </section>`
}
