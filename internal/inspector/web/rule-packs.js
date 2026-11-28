import { useEffect, useState } from './vendor/preact-htm.js'
import { html, useFetch, sendJSON, formatCount, formatTime, ReasonField, Notice, Loading } from './lib.js'

const actionNames = { enforce: 'Маскирование', observe: 'Наблюдение', disabled: 'Выключено' }
const changes = { added: 'Добавлено', changed: 'Изменено', removed: 'Удалено' }
const problem = p => [p.file, p.rule, p.field, p.message, p.detail].filter(Boolean).join(' · ')

function lastFetch(timestamp) {
  const { date, time } = formatTime(timestamp)
  return time === '—' ? 'Ещё не проверен' : time + ' ' + date
}

export function RemoteStatus({ remote }) {
  return html`<div class=${'remote-status notice ' + (remote.error ? 'danger' : 'muted')} role=${remote.error ? 'alert' : 'status'}>
    <div><strong>Общий источник</strong> <code>${remote.source}</code>
      <span class="block small">Версия ${remote.version || '—'} · Последняя успешная проверка: ${lastFetch(remote.last_fetch)}</span>
      ${remote.error && html`<span class="block">Ошибка обновления: ${problem(remote.error)}</span>`}
    </div></div>`
}

function JournalEffect({ replay }) {
  return html`<h4>Прогон по журналу</h4>
    ${replay.available ? html`
      <p class="muted small">Проверено обменов: ${formatCount(replay.flows)} · Полей: ${formatCount(replay.fields)}</p>
      ${replay.rules?.length ? html`<div class="table-scroll"><table class="grid compact">
        <thead><tr><th>Правило</th><th class="num">Маскирование, до → после</th><th class="num">Наблюдение, до → после</th></tr></thead>
        <tbody>${replay.rules.map(r => html`<tr key=${r.rule}><th scope="row"><code>${r.rule}</code></th>
          <td class="num">${formatCount(r.before)} → ${formatCount(r.after)}</td>
          <td class="num">${formatCount(r.observed_before)} → ${formatCount(r.observed_after)}</td></tr>`)}</tbody>
      </table></div>` : html`<p>На проверенных полях число срабатываний не изменилось.</p>`}`
      : html`<${Notice}>В журнале нет доступных исходных запросов для прогона.<//>`}
    ${(replay.skipped > 0 || replay.partial) && html`<p class="muted small">
      ${replay.skipped > 0 && `Пропущено обменов: ${formatCount(replay.skipped)}. `}${replay.partial && 'Прогон выполнен частично.'}</p>`}`
}

function PackPreview({ pack, rollback, control, submitting, setSubmitting, onSaved, onClose }) {
  const [flows, setFlows] = useState('200')
  const [attempt, setAttempt] = useState(0)
  const [result, setResult] = useState(null)
  const [reason, setReason] = useState('')
  const [failure, setFailure] = useState('')
  const source = pack.id || pack.source
  useEffect(() => {
    const ctl = new AbortController()
    setResult(null)
    setFailure('')
    sendJSON('POST', '/api/v1/rule-packs/preview', { source, rollback, flows: Number(flows) }, ctl.signal).then(
      data => { if (!ctl.signal.aborted) setResult(data) },
      err => { if (!ctl.signal.aborted) setFailure(err.data?.error ? problem(err.data.error) : err.message) })
    return () => ctl.abort()
  }, [source, rollback, flows, attempt])
  const save = async e => {
    e.preventDefault()
    if (!result || submitting || !control) return
    setSubmitting(true)
    try {
      await sendJSON('POST', '/api/v1/rule-packs/' + (rollback ? 'rollback' : 'apply'),
        { source, digest: result.digest, reason: reason.trim() || undefined })
      onSaved()
    } catch (err) {
      setResult(null)
      setFailure(err.status === 409 ? 'Набор или каталог изменился. Откройте обновлённый предпросмотр.'
        : err.data?.error ? problem(err.data.error) : err.message)
    } finally { setSubmitting(false) }
  }
  return html`<section class="pack-preview" aria-label="Предпросмотр изменений">
    <div class="editor-head"><h3>${rollback ? 'Изменения при откате' : 'Изменения при обновлении'}</h3><span class="spacer"></span>
      <label>Последних обменов <select value=${flows} disabled=${submitting} onChange=${e => { setResult(null); setFlows(e.currentTarget.value) }}>
        ${[50, 200, 500].map(n => html`<option value=${n}>${n}</option>`)}</select></label>
      <button type="button" class="btn" disabled=${submitting} onClick=${onClose}>Закрыть</button>
    </div>
    ${failure ? html`<${Notice} role="alert" tone="danger">${failure}<//>
      <button type="button" class="btn" onClick=${() => setAttempt(n => n + 1)}>Обновить предпросмотр</button>`
      : !result ? html`<${Loading}/>` : html`
      ${result.changes.length ? html`<div class="table-scroll"><table class="grid compact">
        <thead><tr><th>Правило</th><th>Изменение</th><th>Поля</th><th>Режим, до → после</th></tr></thead>
        <tbody>${result.changes.map(c => html`<tr key=${c.rule}><th scope="row"><code>${c.rule}</code></th><td>${changes[c.change]}</td>
          <td>${c.fields?.join(', ') || '—'}</td><td>${c.before_action === c.after_action ? '—'
            : (actionNames[c.before_action] || '—') + ' → ' + (actionNames[c.after_action] || '—')}</td></tr>`)}</tbody></table></div>`
        : html`<p>Действующие правила не изменились.</p>`}
      ${result.exceptions_changed && html`<${Notice} tone="warn">Изменится список общих исключений.<//>`}
      <${JournalEffect} replay=${result.replay}/>
      ${control && html`<form class="row-actions" onSubmit=${save}>
        <${ReasonField} value=${reason} onChange=${setReason} label="Комментарий к изменению"/>
        <button type="submit" class="btn primary" disabled=${submitting}>
          ${submitting ? 'Применяю…' : rollback ? 'Откатить' : 'Применить'}</button></form>`}`}</section>`
}

function Pack({ pack, control, onSaved }) {
  const [submitting, setSubmitting] = useState(false)
  const [mode, setMode] = useState('')
  const rollback = mode === 'rollback'
  const target = rollback ? pack.previous : pack.available
  const saved = () => {
    setMode('')
    onSaved(rollback ? `Восстановлена предыдущая версия набора ${pack.name}.` : `Набор ${pack.name} обновлён.`)
  }
  return html`<article class="pack-card">
    <h2>${pack.name || 'Набор правил'}</h2>
    <p class="small muted"><code>${pack.source}</code></p>
    <dl class="metrics">
      <div><dt>Установленная версия</dt><dd>${pack.version || '—'}</dd></div>
      <div><dt>Подпись</dt><dd>${!pack.version ? '—' : pack.signed ? 'Проверена' : 'Без подписи'}</dd></div>
      <div><dt>Обновление</dt><dd>${pack.update === 'auto' ? 'Автоматически' : 'Вручную'}</dd></div>
      <div><dt>Последняя проверка</dt><dd>${lastFetch(pack.last_fetch)}</dd></div>
    </dl>
    ${pack.error && html`<${Notice} role="alert" tone="danger">Ошибка обновления: ${problem(pack.error)}<//>`}
    ${pack.available && html`<div class="pack-action"><strong>Доступно обновление ${pack.available}</strong>
      <button type="button" class="btn" disabled=${submitting} onClick=${() => setMode('apply')}>Посмотреть изменения</button></div>`}
    ${pack.previous && html`<div class="pack-action"><span>Предыдущая версия ${pack.previous}</span>
      <button type="button" class="btn" disabled=${submitting} onClick=${() => setMode('rollback')}>Посмотреть откат</button></div>`}
    ${mode && target && html`<${PackPreview} key=${JSON.stringify([mode, pack.version, target])} pack=${pack} rollback=${rollback}
      control=${control} submitting=${submitting} setSubmitting=${setSubmitting} onSaved=${saved} onClose=${() => setMode('')}/>`}
  </article>`
}

export function RulePacks({ control }) {
  const [tick, setTick] = useState(0)
  const [notice, setNotice] = useState('')
  const state = useFetch('/api/v1/rule-status', tick)
  useEffect(() => { const timer = setInterval(() => setTick(n => n + 1), 5000); return () => clearInterval(timer) }, [])
  const saved = message => { setNotice(message); setTick(n => n + 1) }
  return html`<section class="page"><a class="back" href="#/rules">← Все правила</a>
    <div class="editor-head"><h1>Наборы правил</h1><span class="spacer"></span>
      ${!control && html`<span class="chip mode">Только просмотр</span>`}<a class="btn" href="#/rule-history">История изменений</a></div>
    ${notice && html`<${Notice} tone="ok">${notice}<//>`}
    ${state.error ? html`<${Notice} tone="danger" role="alert">${state.error}<//>` : !state.data ? html`<${Loading}/>` : html`
      ${state.data.remote && html`<${RemoteStatus} remote=${state.data.remote}/>`}
      ${state.data.packs?.length ? state.data.packs.map(p => html`<${Pack} key=${p.id || p.source} pack=${p} control=${control} onSaved=${saved}/>`)
        : html`<${Notice}>Наборы не настроены. Укажите источники в <code>rules.packs</code>.<//>`}`}</section>`
}
