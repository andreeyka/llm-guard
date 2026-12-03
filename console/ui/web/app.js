import { render, useEffect, useLayoutEffect, useState } from './vendor/preact-htm.js'
import { html, href, useRoute, useApi, getActor, setActor, cleanActor, formatBytes, formatCount, LOCKED } from './lib.js'
import { Login, signOut } from './login.js'
import { FlowList } from './flows.js'
import { FlowCard } from './flow.js'
import { RulesCatalog, RuleHits, RuleVersion } from './rules.js'
import { RulePage, RuleReport } from './analytics.js'
import { RuleBuilder } from './rule-builder.js'
import { RuleSets } from './rulesets.js'
import { Policy } from './policy.js'
import { Exceptions } from './exceptions.js'
import { Alerts } from './alerts.js'
import { Stats } from './stats.js'
import { PolicyChips } from './modebar.js'
import { Playground } from './playground.js'

import { UNLOCKED, REVISION, can, transport, scopes, reveal, setReveal, isAuthenticated, isRestoring } from './transport.js'

function days(seconds) {
  const d = seconds / 86400
  return d >= 1 ? formatCount(Math.round(d * 10) / 10) + ' дн.' : formatCount(Math.round(seconds / 3600)) + ' ч'
}

function ActorSignature() {
  const [actor, setSaved] = useState(getActor)
  const [editing, setEditing] = useState(actor === null)
  const [draft, setDraft] = useState(actor || '')
  useEffect(() => {
    if (getActor() === null) setActor('') // Remember that this browser has seen the optional prompt.
    const sync = () => setSaved(getActor())
    addEventListener('storage', sync)
    return () => removeEventListener('storage', sync)
  }, [])
  const finish = value => { setActor(value); setSaved(getActor()); setEditing(false) }
  const close = () => { setSaved(getActor()); setEditing(false) }
  return html`<button type="button" class="chip actor-signature" title="Изменить подпись в истории изменений"
    onClick=${() => { setDraft(getActor() || ''); setEditing(true) }}>${actor ? '✎ ' + actor : 'Добавить подпись'}</button>
    ${editing && html`<form class="popover signature-dialog" role="dialog" aria-labelledby="signature-title"
      onKeyDown=${e => { if (e.key === 'Escape') close() }}
      onSubmit=${e => { e.preventDefault(); finish(draft) }}>
      <label class="field"><strong id="signature-title">Как вас подписать в истории изменений?</strong>
        <input type="text" value=${draft} placeholder="Имя или псевдоним" autofocus onInput=${e => setDraft(e.currentTarget.value)}/></label>
      <span class="muted small">Необязательно. До 64 печатных символов.</span>
      <div class="row-actions"><button type="submit" class="btn primary" disabled=${draft.trim() !== cleanActor(draft)}>Сохранить</button>
        <button type="button" class="btn" onClick=${close}>${actor === null ? 'Пропустить' : 'Отмена'}</button></div>
    </form>`}`
}

const nav = [['flows', 'Обмены'], ['policy', 'Политика и режимы'], ['rules', 'Правила'], ['rulesets', 'Наборы правил'], ['exceptions', 'Исключения'], ['stats', 'Статистика']]

function Header({ section, status, alerts }) {
  const s = status.data
  const c = s?.capture || {}
  return html`<header class="top">
    <a class="brand" href="#/flows"><img src="favicon.svg" alt="" width="22" height="22"/><span>LLM Guard</span></a>
    <nav class="tabs main-nav" aria-label="Разделы">
      ${nav.map(([id, label]) => html`<a href=${'#/' + id} aria-current=${section === id ? 'page' : null}>${label}
        ${id === 'rulesets' && s?.rulesets_updates_available > 0 && html`<span class="update-dot" title="Есть обновления"></span>`}</a>`)}
    </nav>
    <${PolicyChips} status=${s}/>
    ${s && html`<div class="chips" aria-label="Состояние журнала">
      <span class="chip" title="Срок хранения записей">${days(c.retention_seconds)}</span>
      <span class="chip" title="Размер базы журнала на диске">${formatBytes(s.disk_bytes)}</span>
      ${s.dropped > 0 && html`<span class="chip warn" title="Записи, не попавшие в журнал из-за переполнения очереди">Потеряно: ${formatCount(s.dropped)}</span>`}
      ${can('alerts.list') && html`<a class=${'chip' + (alerts.data?.active ? ' warn' : '')} href="#/alerts" aria-current=${section === 'alerts' ? 'page' : null}>Оповещения: ${formatCount(alerts.data?.active || 0)}</a>`}
      ${scopes().includes('reveal') && html`<label class="chip"><input type="checkbox" checked=${reveal} onChange=${e => setReveal(e.target.checked)}/> Раскрыть значения</label>`}
      ${(s.rule_control || scopes().includes('edit')) && html`<${ActorSignature}/>`}
      <button class="chip" type="button" onClick=${signOut} title="Забыть ключ на этом устройстве">Выйти</button>
    </div>`}
  </header>`
}

function App() {
  const { parts, query } = useRoute()
  const [section, id, tab, detail] = parts
  const [authTick, setAuthTick] = useState(0)
  const [locked, setLocked] = useState(() => !isAuthenticated())
  const [restoring, setRestoring] = useState(isRestoring)
  const [tick, setTick] = useState(0)
  const status = useApi(locked ? null : 'health.status', {}, section + ':' + authTick + ':' + tick)
  const alerts = useApi(locked || !can('alerts.list') ? null : 'alerts.list', {}, section + tick)
  const refresh = () => setTick(n => n + 1)
  useEffect(() => {
    if (locked) return
    const timer = setInterval(refresh, Math.max(1000, transport.poll_interval_ms || 5000))
    return () => clearInterval(timer)
  }, [locked])
  useLayoutEffect(() => {
    const lock = () => { setLocked(true); setRestoring(isRestoring()) }
    const unlock = () => { setLocked(false); setRestoring(false); setAuthTick(n => n + 1) }
    addEventListener(LOCKED, lock)
    addEventListener(UNLOCKED, unlock)
    addEventListener(REVISION, refresh)
    // S5 keeps the iframe hidden until the exchange ACK. Deferred effects
    // may miss that ACK's login event; reconcile with the memory credential.
    setLocked(!isAuthenticated())
    setRestoring(isRestoring())
    return () => { removeEventListener(LOCKED, lock); removeEventListener(UNLOCKED, unlock); removeEventListener(REVISION, refresh) }
  }, [])
  if (locked) return restoring ? html`<main class="login"><p class="muted" role="status">Проверка сессии…</p></main>` : html`<${Login}/>`
  const s = status.data
  let main
  if (section === 'flows' || !section) {
    const rule = query.get('rule')
    const list = rule ? html`<${RuleHits} rule=${rule} query=${query} selected=${id}/>` : html`<${FlowList} query=${query} selected=${id}/>`
    main = html`<div class=${'split' + (id ? ' has-detail' : '')}>
      <section class="pane list-pane">${list}</section>
      ${id && html`<${FlowCard} key=${id} id=${id} tab=${tab} detail=${detail} query=${query}/>`}
    </div>`
  } else if (section === 'policy') {
    main = html`<${Policy} query=${query} onChanged=${refresh}/>`
  } else if (section === 'rules') {
    if (id === 'builder') main = html`<${RuleBuilder} key=${query.toString()} query=${query}/>`
    else if (!id) main = html`<${RulesCatalog} query=${query}/>`
    else if (tab === 'versions') main = html`<${RuleVersion} rule=${id} revision=${detail}/>`
    else main = html`<${RulePage} key=${id} id=${id} tab=${tab}/>`
  } else if (section === 'rulesets') {
    main = html`<${RuleSets} onChanged=${refresh}/>`
  } else if (section === 'exceptions') {
    main = html`<${Exceptions}/>`
  } else if (section === 'playground') {
    main = html`<${Playground} key=${query.toString()} query=${query}/>`
  } else if (section === 'rule-report') {
    main = html`<${RuleReport}/>`
  } else if (section === 'alerts') {
    main = html`<${Alerts} result=${alerts}/>`
  } else if (section === 'stats') {
    main = html`<${Stats} status=${s}/>`
  } else {
    main = html`<p class="notice" role="status">Раздел не найден. <a href=${href(['flows'])}>К обменам</a></p>`
  }
  return html`<${Header} section=${section === 'rule-report' || section === 'playground' ? 'rules' : section || 'flows'} status=${status} alerts=${alerts}/><main key=${authTick}>${main}</main>`
}

render(html`<${App}/>`, document.getElementById('root'))
