// Move saved console entries into a project layer, or export the reviewed diff.
import { useEffect, useRef, useState } from './vendor/preact-htm.js'
import { html, useFetch, sendJSON, HTTPError, LOCKED, ReasonField, Notice, Loading } from './lib.js'

export const consoleFile = 'console-rules.yaml'
const endpoint = '/api/v1/rule-promote'
const problems = {
  console_changed: 'Файл консоли изменился на диске. Перечитайте правила.',
  target_changed: 'Файл проекта изменился на диске. Перечитайте правила.',
  promotion_target: 'Выберите другой файл проекта.',
  promotion_read_only: 'Нет прав на запись в каталог или файл правил.',
  preview_changed: 'Файлы изменились. Обновите и проверьте патч перед переносом.',
  not_console: 'Выбранной записи больше нет в слое консоли.',
}

function describe(error) {
  const p = error.data?.error
  if (!p) return error.message
  return [problems[p.kind] || p.message, p.file, p.rule, p.detail].filter(Boolean).join(' · ')
}

async function getPatch(url, signal) {
  const res = await fetch(url, { signal, cache: 'no-store', headers: { Accept: 'text/plain' } })
  if (res.status === 401) dispatchEvent(new Event(LOCKED))
  if (!res.ok) {
    const err = new HTTPError(res.status)
    err.data = await res.json().catch(() => null)
    throw err
  }
  return { patch: await res.text(), etag: res.headers.get('ETag') }
}

function downloadPatch(target, patch) {
  const link = document.createElement('a')
  const url = URL.createObjectURL(new Blob([patch], { type: 'text/plain;charset=utf-8' }))
  link.href = url
  link.download = target + '.patch'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function PromoteDialog({ ids, writable, onClose, onMoved }) {
  const dialog = useRef(null)
  const [choice, setChoice] = useState(null)
  const [name, setName] = useState('')
  const [reason, setReason] = useState('')
  const [attempt, setAttempt] = useState(0)
  const status = useFetch('/api/v1/rule-status', attempt)
  const files = (status.data?.files || []).filter(f => f.kind === 'project').map(f => f.name)
  const file = choice ?? files[0] ?? ''
  const target = file || name
  const duplicateName = !file && files.includes(name)
  const valid = file ? files.includes(file) : !duplicateName && /^[a-z0-9_-][a-z0-9_.-]*\.yaml$/.test(name) && name !== consoleFile
  const query = new URLSearchParams({ target })
  for (const id of ids || []) query.append('id', id)
  const remote = status.data?.remote
  const url = valid && status.data && !remote ? endpoint + '?' + query : ''
  const [preview, setPreview] = useState(null)
  const [busy, setBusy] = useState(false)
  const current = url && preview?.url === url && preview.attempt === attempt ? preview : null

  const reviewed = typeof current?.patch === 'string'
  const canMove = writable && reviewed && !current.error && !busy

  useEffect(() => {
    const el = dialog.current
    el.showModal()
    return () => el.close()
  }, [])

  useEffect(() => {
    if (!url) return
    const ctl = new AbortController()
    const timer = setTimeout(() => getPatch(url, ctl.signal).then(
      result => { if (!ctl.signal.aborted) setPreview({ url, attempt, ...result }) },
      err => { if (!ctl.signal.aborted) setPreview({ url, attempt, error: describe(err) }) }), 200)
    return () => { clearTimeout(timer); ctl.abort() }
  }, [url, attempt])

  const move = async () => {
    if (!canMove) return
    setBusy(true)
    try {
      await sendJSON('POST', endpoint, { target, ids, reason: reason.trim() || undefined, preview: current.etag || undefined })
      onMoved(target)
    } catch (err) {
      // A read-only directory still permits export of the reviewed patch.
      const previous = err.data?.error?.kind === 'promotion_read_only' ? current : null
      setPreview({ ...previous, url, attempt, error: describe(err) })
    } finally {
      setBusy(false)
    }
  }

  return html`<dialog ref=${dialog} class="promote-dialog" aria-labelledby="promote-title" aria-describedby="promote-scope"
    onCancel=${e => { e.preventDefault(); if (!busy) onClose() }}>
    <h2 id="promote-title">Перенести в файл проекта</h2>
    <p class="small" id="promote-scope">${ids ? html`Правила из <code>${consoleFile}</code>: ${ids.join(', ')}` : html`Все правила из <code>${consoleFile}</code>`}</p>
    ${status.error && html`<${Notice} role="alert" tone="danger">${status.error}<//>`}
    ${!status.data && status.loading && html`<${Loading}/>`}
    ${remote && html`<${Notice}>На сервере настроен общий источник <code>${remote.source}</code>. Измените правила в репозитории источника и опубликуйте новую версию набора.<//>`}
    ${status.data && !remote && html`<label class="field"><span class="field-label">Файл проекта</span>
      <select value=${file} disabled=${busy} onChange=${e => setChoice(e.currentTarget.value)}>
        ${files.map(f => html`<option value=${f}>${f}</option>`)}
        <option value="">Новый файл…</option>
      </select></label>
      ${!file && html`<label class="field audit-field"><span class="field-label">Имя нового файла</span>
        <input type="text" value=${name} spellcheck="false" placeholder="team.yaml" disabled=${busy} aria-invalid=${!!name && !valid}
          onInput=${e => setName(e.currentTarget.value)}/>
        ${name && !valid && html`<small class="muted">${duplicateName ? 'Файл с таким именем уже есть. Выберите его в списке файлов проекта.'
          : 'Укажите имя с расширением .yaml. Допустимы a–z, 0–9, «_», «-» и точки внутри имени. Имя ' + consoleFile + ' зарезервировано.'}</small>`}</label>`}
      ${url && !current && html`<${Loading}/>`}
      ${current?.error && html`<${Notice} tone="danger" role="alert">${current.error}<//>`}
      ${current?.patch && html`<pre class="code" tabindex="0" aria-label="Предпросмотр патча">${current.patch}</pre>`}
      ${current?.patch === '' && html`<${Notice}>В файле проекта уже есть эти изменения. При переносе будут удалены только выбранные записи из файла консоли.<//>`}
      ${writable ? html`<${ReasonField} value=${reason} onChange=${setReason} label="Комментарий к переносу"/>`
        : html`<p class="muted small">Запись в файлы проекта отключена. Патч можно скачать.</p>`}`}
    <div class="row-actions">
      ${!remote && html`<button type="button" class="btn primary" disabled=${!canMove} onClick=${move}>${busy ? 'Переношу…' : 'Перенести'}</button>
      <button type="button" class="btn" disabled=${busy || !reviewed} onClick=${() => downloadPatch(target, current.patch)}>Скачать как патч</button>`}
      ${(current?.error || status.error) && html`<button type="button" class="btn" onClick=${() => setAttempt(a => a + 1)}>Обновить</button>`}
      <button type="button" class="btn" disabled=${busy} onClick=${onClose}>Отмена</button>
    </div>
  </dialog>`
}
