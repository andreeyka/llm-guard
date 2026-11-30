import { useState } from './vendor/preact-htm.js'
import { api, html, sendJSON, ReasonField, Notice } from './lib.js'
import { changeError } from './exceptions.js'

const size = new TextEncoder()
const maxExamples = 50
const maxBytes = 4 * 1024

// Build one editor save for the entire selection, including marks outside the top list.
async function prepareExamples(rule, mark) {
  const path = api('rule?rule=') + encodeURIComponent(rule)
  const src = await sendJSON('GET', api('rule-source?rule=') + encodeURIComponent(rule))
  const marks = mark ? [mark] : await sendJSON('GET', api('rule-verdicts?rule=') + encodeURIComponent(rule))
  const examples = { match: [...(src.model.examples?.match || [])], skip: [...(src.model.examples?.skip || [])] }
  const added = []
  let unavailable = 0
  for (const v of marks) {
    let text
    if (!v.flow_id || !v.hit_id) { unavailable++; continue }
    try {
      const snippet = await sendJSON('GET', api(`hit-snippet?flow=${encodeURIComponent(v.flow_id)}&hit=${encodeURIComponent(v.hit_id)}`))
      if (snippet.rule !== rule || snippet.value !== v.value) throw new Error('Срабатывание не соответствует отмеченному значению.')
      text = snippet.text
    } catch (e) {
      if (!mark && e.data?.error?.kind === 'snippet_unavailable') { unavailable++; continue }
      throw e
    }
    const key = v.verdict === 'confirmed' ? 'match' : 'skip'
    if (examples[key].includes(text)) continue
    if (size.encode(text).length > maxBytes) throw new Error('Один пример может занимать до 4 КиБ.')
    if (examples.match.length + examples.skip.length >= maxExamples) throw new Error('У правила может быть до 50 примеров match и skip суммарно.')
    examples[key].push(text)
    added.push({ key, text })
  }
  return { added, unavailable, path, version: src.version, model: { ...src.model, examples } }
}

export function VerdictExamples({ rule, mark, canBan, onSaved }) {
  const [draft, setDraft] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [reason, setReason] = useState('')
  const prepare = async () => {
    setError('')
    setReason('')
    setBusy(true)
    try { setDraft(await prepareExamples(rule, mark)) }
    catch (e) { setError(changeError(e)) }
    finally { setBusy(false) }
  }
  const save = async () => {
    setBusy(true)
    setError('')
    try {
      await sendJSON('PUT', draft.path, { source: JSON.stringify(draft.model), version: draft.version, reason: reason.trim() || undefined })
      setDraft(null)
      onSaved(`Сохранено примеров: ${draft.added.length}.`)
    } catch (e) {
      const skip = e.data?.error?.field?.startsWith('examples.skip')
      setError(changeError(e) + (skip && canBan ? ' Чтобы исключить это значение, нажмите «Не маскировать».' : ''))
    } finally { setBusy(false) }
  }
  return html`<button class="btn small" type="button" onClick=${prepare} disabled=${busy || !!draft}>${mark ? 'В примеры' : 'Все отмеченные → в примеры'}</button>
    ${draft && html`<div class="side-card">
      ${draft.unavailable > 0 && html`<${Notice} tone="warn">Пропущено отметок без доступного оригинала: ${draft.unavailable}.<//>`}
      ${draft.added.length ? html`<strong>Записать в правило и историю</strong>
        <ul class="examples">${draft.added.map(({ key, text }) => html`<li><span class="badge">${key}</span> <code class="snippet">${text}</code></li>`)}</ul>
        <${ReasonField} label="Комментарий к изменению" value=${reason} onChange=${setReason}/>`
        : html`<span>Новых примеров для сохранения нет.</span>`}
      <div class="row-actions">${draft.added.length > 0 && html`<button class="btn primary small" disabled=${busy} onClick=${save}>Сохранить примеры</button>`}
        <button class="btn small" disabled=${busy} onClick=${() => { setDraft(null); setError('') }}>Закрыть</button></div>
    </div>`}
    ${error && html`<span class="small danger-text" role="alert">${error}</span>`}`
}
