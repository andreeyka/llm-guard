import { render, useEffect, useLayoutEffect, useState } from './vendor/preact-htm.js'
import { api, html, href, useRoute, useFetch, getActor, setActor, cleanActor, formatBytes, formatCount, LOCKED } from './lib.js'
import { Login, signOut } from './login.js'
import { FlowList } from './flows.js'
import { FlowCard } from './flow.js'
import { RuleList, RuleHits, RuleVersion } from './rules.js'
import { RulePacks } from './rule-packs.js'
import { Exceptions } from './exceptions.js'
import { Alerts } from './alerts.js'
import { Stats } from './stats.js'
import { RuleEditor } from './rule-editor.js'
import { RuleHistory } from './history.js'
import { RulePage, RuleReport } from './analytics.js'

import { UNLOCKED, can, transport, scopes, reveal, setReveal, isAuthenticated, isRestoring } from './transport.js'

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
  const finish = value => {
    setActor(value)
    setSaved(getActor())
    setEditing(false)
  }
  const close = () => { setSaved(getActor()); setEditing(false) }
  return html`<button type="button" class="chip actor-signature" title="Изменить подпись в истории изменений"
    onClick=${() => { setDraft(getActor() || ''); setEditing(true) }}>${actor ? 'Подпись: ' + actor : 'Добавить подпись'}</button>
    ${editing && html`<form class="confirm-bar audit-dialog signature-dialog" role="dialog" aria-labelledby="signature-title"
      onKeyDown=${e => { if (e.key === 'Escape') close() }}
      onSubmit=${e => { e.preventDefault(); finish(draft) }}>
      <label class="field audit-field"><strong id="signature-title">Как вас подписать в истории изменений?</strong>
        <input type="text" value=${draft} placeholder="Имя или псевдоним" autofocus onInput=${e => setDraft(e.currentTarget.value)}/></label>
      <span class="muted small">Необязательно. До 64 печатных символов.</span>
      <div class="row-actions"><button type="submit" class="btn primary" disabled=${draft.trim() !== cleanActor(draft)}>Сохранить</button>
        <button type="button" class="btn" onClick=${close}>${actor === null ? 'Пропустить' : 'Отмена'}</button></div>
    </form>`}`
}

function Header({ section, status, alerts }) {
  const s = status.data
  const nav = [['flows', 'Обмены'], ['rules', 'Правила'], ['stats', 'Статистика']]
  return html`<header class="top">
    <a class="brand" href="#/flows"><img src="favicon.svg" alt="" width="22" height="22"/><span>LLM Guard</span><small>журнал</small></a>
    <nav class="tabs" aria-label="Разделы">
      ${nav.map(([id, label]) => html`<a href=${'#/' + id} aria-current=${section === id ? 'page' : null}>${label}</a>`)}
    </nav>
    ${s && html`<div class="chips" aria-label="Состояние журнала">
      <span class="chip" title="Срок хранения записей">Хранение: ${days(s.retention_seconds)}</span>
      <span class="chip" title="Что сохраняется в журнале">${!s.store_bodies ? 'Только метаданные' : s.store_originals ? 'Оригиналы и копии' : 'Только маскированные копии'}</span>
      <span class="chip" title="Размер базы журнала на диске">БД: ${formatBytes(s.disk_bytes)}</span>
      <span class=${'chip' + (s.dropped ? ' warn' : '')} title="Записи, не попавшие в журнал из-за переполнения очереди">Потеряно: ${formatCount(s.dropped)}</span>
      ${can('alerts.list') && html`<a class=${'chip' + (alerts.data?.active ? ' warn' : '')} href="#/alerts" aria-current=${section === 'alerts' ? 'page' : null}>Оповещения: ${formatCount(alerts.data?.active)}</a>`}
      ${scopes().includes('reveal') && html`<label class="chip"><input type="checkbox" checked=${reveal} onChange=${e => setReveal(e.target.checked)}/> Раскрыть значения</label>`}
      ${s.rule_control && html`<${ActorSignature}/>`}
      ${s.console_auth && html`<button class="chip" type="button" onClick=${signOut} title="Забыть ключ на этом устройстве">Выйти</button>`}
    </div>`}
  </header>`
}

function App() {
  const route = useRoute()
  const { parts, query } = route
  const [section, id, tab, detail] = parts
  const [authTick, setAuthTick] = useState(0)
  const [locked, setLocked] = useState(() => !isAuthenticated())
  const [restoring, setRestoring] = useState(isRestoring)
  const [tick, setTick] = useState(0)
  const status = useFetch(locked ? null : api('status'), section + ':' + authTick + ':' + tick)
  const alerts = useFetch(locked || !can('alerts.list') ? null : api('alerts'), section + tick)
  useEffect(() => {
    if (locked) return
    const timer = setInterval(() => setTick(n => n + 1), Math.max(1000, transport.poll_interval_ms || 5000))
    return () => clearInterval(timer)
  }, [locked])
  useLayoutEffect(() => {
    const lock = () => { setLocked(true); setRestoring(isRestoring()) }
    const unlock = () => { setLocked(false); setRestoring(false); setAuthTick(n => n + 1) }
    addEventListener(LOCKED, lock)
    addEventListener(UNLOCKED, unlock)
    // S5 keeps the iframe hidden until the exchange ACK. Deferred effects
    // may miss that ACK's login event; reconcile with the memory credential.
    setLocked(!isAuthenticated())
    setRestoring(isRestoring())
    return () => { removeEventListener(LOCKED, lock); removeEventListener(UNLOCKED, unlock) }
  }, [])
  if (locked) return restoring ? html`<main class="login"><p class="muted" role="status">Проверка сессии…</p></main>` : html`<${Login}/>`
  let main
  if (section === 'flows' || !section) {
    const rule = query.get('rule')
    const list = rule ? html`<${RuleHits} rule=${rule} query=${query} selected=${id}/>` : html`<${FlowList} query=${query} selected=${id}/>`
    main = html`<div class=${'split' + (id ? ' has-detail' : '')}>
      <section class="pane list-pane">${list}</section>
      ${id && html`<${FlowCard} key=${id} id=${id} tab=${tab} detail=${detail} query=${query}/>`}
    </div>`
  } else if (section === 'rules') {
    main = !id ? html`<${RuleList} promote=${!!status.data?.rule_promote} query=${query} control=${!!status.data?.rule_control}
      maskStyle=${status.data?.mask_style} refreshStatus=${() => setTick(n => n + 1)}/>`
      : tab === 'versions' ? html`<${RuleVersion} rule=${id} revision=${detail} control=${!!status.data?.rule_control}/>`
      : html`<${RulePage} promote=${!!status.data?.rule_promote} key=${id} id=${id} tab=${tab} query=${query} control=${!!status.data?.rule_control}/>`
  } else if (section === 'rule-editor') {
    main = status.data ? html`<${RuleEditor} key=${id || 'new'} id=${id} query=${query} status=${status.data}/>` : null
  } else if (section === 'rule-packs') {
    main = html`<${RulePacks} control=${!!status.data?.rule_control}/>`
  } else if (section === 'exceptions') {
    main = html`<${Exceptions} control=${!!status.data?.rule_control}/>`
  } else if (section === 'rule-report') {
    main = html`<${RuleReport}/>`
  } else if (section === 'rule-history') {
    main = html`<${RuleHistory} key=${query.get('rule') || ''} query=${query} control=${!!status.data?.rule_control}/>`
  } else if (section === 'alerts') {
    main = html`<${Alerts} result=${alerts}/>`
  } else if (section === 'stats') {
    main = html`<${Stats} status=${status.data}/>`
  } else {
    main = html`<p class="notice" role="status">Раздел не найден. <a href=${href(['flows'])}>К обменам</a></p>`
  }
  return html`<${Header} section=${['rule-editor', 'rule-history', 'rule-report', 'exceptions', 'rule-packs'].includes(section) ? 'rules' : section || 'flows'} status=${status} alerts=${alerts}/><main key=${authTick}>${main}</main>`
}

render(html`<${App}/>`, document.getElementById('root'))
