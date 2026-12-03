import { render, useEffect, useLayoutEffect, useState } from './vendor/preact-htm.js'
import { html, href, useRoute, useApi, LOCKED } from './lib.js'
import { Login, signOut } from './login.js'
import { FlowList } from './flows.js'
import { FlowCard } from './flow.js'
import { RulesCatalog, RuleHits, RuleVersion } from './rules.js'
import { RulePage, RuleReport } from './analytics.js'
import { RuleBuilder } from './rule-builder.js'
import { Playground } from './playground.js'
import { Settings } from './settings.js'

import { UNLOCKED, REVISION, can, embedded, transport, isAuthenticated, isRestoring } from './transport.js'

const nav = [
  ['flows', 'Обмены'],
  ['rules', 'Правила'],
  ['playground', 'Проверка'],
  ['settings', 'Настройки'],
]

function StatusPill({ status }) {
  if (status.error) {
    return html`<span class="status-pill danger" title=${status.error}><span class="status-dot"></span><span>Нет связи</span></span>`
  }
  const s = status.data
  if (!s) return null
  const problem = s.last_error || s.problems?.find(p => p.message)?.message || (s.healthy === false ? 'Ошибка политики' : '')
  if (problem) {
    return html`<a class="status-pill warn" href="#/rules?view=health" title=${problem}><span class="status-dot"></span><span>Ошибка политики</span></a>`
  }
  const updates = s.rulesets_updates_available || 0
  if (updates > 0) {
    return html`<a class="status-pill warn" href="#/rules?view=rulesets" title="Доступны обновления наборов правил"><span class="status-dot"></span><span>Обновления правил (${updates})</span></a>`
  }
  return html`<span class="status-pill ok" title="Политика применена и активна"><span class="status-dot"></span><span>Защита активна</span></span>`
}

function Header({ section, status }) {
  return html`<header class=${'top' + (embedded ? ' embedded' : '')}>
    <a class="brand" href="#/flows"><img src="favicon.svg" alt="" width="20" height="20"/><span>LLM Guard</span></a>
    <nav class="tabs main-nav" aria-label="Разделы">
      ${nav.map(([id, label]) => html`<a href=${'#/' + id} aria-current=${section === id ? 'page' : null}>${label}</a>`)}
    </nav>
    <${StatusPill} status=${status}/>
    ${!embedded && html`<div class="top-actions"><button class="btn small" type="button" onClick=${signOut} title="Забыть ключ на этом устройстве">Выйти</button></div>`}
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
  const alerts = useApi(locked || !can('alerts.list') ? null : 'alerts.list', {}, section + ':' + tick)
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
  } else if (section === 'rules') {
    if (id === 'builder') main = html`<${RuleBuilder} key=${query.toString()} query=${query}/>`
    else if (!id) main = html`<${RulesCatalog} query=${query} onChanged=${refresh}/>`
    else if (tab === 'versions') main = html`<${RuleVersion} rule=${id} revision=${detail}/>`
    else main = html`<${RulePage} key=${id} id=${id} tab=${tab}/>`
  } else if (section === 'playground') {
    main = html`<${Playground} key=${query.toString()} query=${query}/>`
  } else if (section === 'settings') {
    main = html`<${Settings} status=${s} alerts=${alerts} onChanged=${refresh}/>`
  } else if (section === 'rule-report') {
    main = html`<${RuleReport}/>`
  } else {
    main = html`<p class="notice" role="status">Раздел не найден. <a href=${href(['flows'])}>К обменам</a></p>`
  }
  const activeTab = section === 'rule-report' ? 'rules' : (section || 'flows')
  return html`<${Header} section=${activeTab} status=${status}/><main key=${authTick}>${main}</main>`
}

render(html`<${App}/>`, document.getElementById('root'))
