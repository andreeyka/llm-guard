// External YAML rule-sets: remote HTTPS (with optional bearer token from a
// server env var) or local YAML files / directories, update checks, diff and
// conflict preview, apply, rollback and one-click subscription from a manifest.
import { useEffect, useState } from './vendor/preact-htm.js'
import { html, apiMutate, useApi, useMutation, can, Field, Modal, Toggle, ErrorNotice, Notice, Loading, formatStamp, formatCount, categoryLabels, actionLabels } from './lib.js'
import { AuditKpis, AuditTables } from './health.js'

const HOUR = 3600e9
const intervals = [[0, 'Вручную'], [HOUR, 'Каждый час'], [6 * HOUR, 'Каждые 6 часов'], [24 * HOUR, 'Раз в сутки'], [168 * HOUR, 'Раз в неделю']]
const intervalLabel = ns => intervals.find(([v]) => v === ns)?.[1] || (ns ? Math.round(ns / HOUR) + ' ч' : 'Вручную')
const manifestPlaceholder = 'https://raw.githubusercontent.com/andreeyka/llm-guard-rules/main/manifest.yaml'
const tokenHint = 'Для закрытого репозитория укажите имя переменной окружения сервера с токеном.'
const short = d => d ? d.replace(/^sha256:/, '').slice(0, 12) : '—'

function SubscriptionForm({ initial, onClose, onSaved }) {
  const [s, setS] = useState(() => ({ type: 'remote', url: '', path: '', token_env: '', update_interval: 24 * HOUR, auto_apply: false, enabled: true, ...initial }))
  const [tab, setTab] = useState(initial?.id ? s.type : 'remote')
  const m = useMutation()
  const set = (k, v) => setS(x => ({ ...x, [k]: v }))
  const save = async e => {
    e.preventDefault()
    const sub = { ...s, type: tab }
    if (sub.url) sub.url = sub.url.trim()
    if (sub.token_env) sub.token_env = sub.token_env.trim()
    for (const k of ['url', 'path', 'token_env']) if (!sub[k]) delete sub[k]
    if (tab === 'local') { delete sub.url; delete sub.token_env; sub.update_interval = 0 } else delete sub.path
    try { await m.run('rulesets.upsert', { subscription: sub }); onSaved() } catch { /* shown */ }
  }
  return html`<div class="form-grid">
    ${!initial?.id && html`<div class="segmented wide" role="radiogroup" aria-label="Способ подключения">${[['remote', 'По ссылке'], ['local', 'Файл или папка на сервере'], ['manifest', 'Из каталога']].map(([k, l]) =>
      html`<button type="button" role="radio" aria-checked=${tab === k} onClick=${() => setTab(k)}>${l}</button>`)}</div>`}
    ${tab === 'manifest' ? html`<div class="wide"><${ManifestBrowser} onSubscribed=${onSaved}/></div>` : html`<form class="form-grid wide" onSubmit=${save}>
      ${tab === 'remote' ? html`
        <${Field} label="Ссылка на YAML-файл с правилами" wide><input class="mono" type="url" required value=${s.url} onInput=${e => set('url', e.currentTarget.value)} placeholder="https://…/rules/core-secrets.yaml"/><//>
        <${Field} label="Переменная с токеном" hint=${tokenHint}>
          <input class="mono" type="text" value=${s.token_env} placeholder="LLM_GUARD_RULES_TOKEN" pattern="[A-Za-z_][A-Za-z0-9_]*" onInput=${e => set('token_env', e.currentTarget.value)}/><//>
        <${Field} label="Проверка обновлений"><select value=${s.update_interval} onChange=${e => set('update_interval', Number(e.currentTarget.value))}>
          ${intervals.map(([v, l]) => html`<option value=${v}>${l}</option>`)}</select><//>
        <label class="check"><input type="checkbox" checked=${s.auto_apply} onChange=${e => set('auto_apply', e.currentTarget.checked)}/> Применять обновления автоматически</label>`
      : html`<${Field} label="Путь к YAML-файлу или папке на сервере" wide><input class="mono" type="text" required value=${s.path} onInput=${e => set('path', e.currentTarget.value)} placeholder="/etc/llm-guard/rules/team.yaml"/><//>`}
      <label class="check"><input type="checkbox" checked=${s.enabled} onChange=${e => set('enabled', e.currentTarget.checked)}/> Включён</label>
      <div class="wide"><${ErrorNotice} error=${m.error}/></div>
      <div class="row-actions wide"><button type="submit" class="btn primary" disabled=${m.busy}>${m.busy ? 'Загрузка…' : initial?.id ? 'Сохранить' : 'Подключить'}</button>
        <button type="button" class="btn" onClick=${onClose}>Отмена</button></div>
    </form>`}</div>`
}

function ManifestBrowser({ onSubscribed }) {
  const [url, setURL] = useState('')
  const [tokenEnv, setTokenEnv] = useState('')
  const [manifest, setManifest] = useState(null)
  const [state, setState] = useState({})
  const [done, setDone] = useState(new Set())
  const fetchManifest = async e => {
    e.preventDefault()
    setState({ busy: true })
    try {
      const body = { url }
      if (tokenEnv.trim()) body.token_env = tokenEnv.trim()
      setManifest(await apiMutate('rulesets.manifest', body)); setState({})
    } catch (err) { setState({ error: err }) }
  }
  const subscribe = async entry => {
    setState({ busy: entry.id })
    const subscription = { id: entry.id, type: 'remote', url: entry.url, update_interval: 24 * HOUR, auto_apply: false, enabled: true }
    if (tokenEnv.trim()) subscription.token_env = tokenEnv.trim()
    try { await apiMutate('rulesets.upsert', { subscription }); setDone(new Set([...done, entry.id])); setState({}); onSubscribed?.(false) } catch (err) { setState({ error: err }) }
  }
  return html`<div class="manifest">
    <form class="form-grid" onSubmit=${fetchManifest}>
      <${Field} label="Ссылка на каталог (manifest.yaml)" wide><input class="mono" type="url" required value=${url} placeholder=${manifestPlaceholder} onInput=${e => setURL(e.currentTarget.value)}/><//>
      <${Field} label="Переменная с токеном" hint=${tokenHint}><input class="mono" type="text" value=${tokenEnv} placeholder="LLM_GUARD_RULES_TOKEN" onInput=${e => setTokenEnv(e.currentTarget.value)}/><//>
      <div class="row-actions wide"><button type="submit" class="btn primary" disabled=${state.busy === true || !url}>Загрузить каталог</button></div>
    </form>
    <${ErrorNotice} error=${state.error}/>
    ${manifest && html`<p class="muted small">${manifest.updated_at ? `Обновлён ${formatStamp(manifest.updated_at)} · ` : ''}наборов: ${formatCount(manifest.rulesets?.length || 0)}</p>
      <div class="catalog-grid">${(manifest.rulesets || []).map(e => html`<article class="catalog-card" key=${e.id}>
        <header><h3>${e.name || e.id}</h3><span class="badge">v${e.version}</span></header>
        <p class="muted small">${e.description || ''}</p>
        <p class="small"><code>${e.id}</code>${e.rule_count ? ` · ${formatCount(e.rule_count)} правил` : ''} ${e.default_enabled && html`<span class="badge ok">рекомендован</span>`}</p>
        <footer>${done.has(e.id) ? html`<span class="badge ok">Подключён ✓</span>`
          : html`<button type="button" class="btn small primary" disabled=${!!state.busy} onClick=${() => subscribe(e)}>${state.busy === e.id ? 'Подключение…' : 'Подключить'}</button>`}</footer>
      </article>`)}</div>`}
  </div>`
}

function DiffList({ title, items, tone }) {
  if (!items?.length) return null
  return html`<div class=${'diff-block ' + tone}><h4>${title} <span class="count">${items.length}</span></h4>
    <ul>${items.map(r => html`<li><code>${r.id}</code> ${r.title && html`<span>${r.title}</span>`} ${r.category && html`<span class="tag">${categoryLabels[r.category] || r.category}</span>`}
      ${r.tier && html`<span class="tag">${r.tier}</span>`} ${r.action && html`<span class=${'tag act-' + r.action}>${actionLabels[r.action] || r.action}</span>`}</li>`)}</ul></div>`
}

function Preview({ item, onClose, onApplied }) {
  const st = item.status
  const [state, setState] = useState({ loading: true })
  const m = useMutation()
  useEffect(() => { apiMutate('rulesets.preview', { id: st.id }).then(data => setState({ data }), error => setState({ error })) }, [])
  const apply = async () => { try { await m.run('rulesets.apply', { id: st.id, expected_digest: st.available_digest }); onApplied() } catch { /* shown */ } }
  const d = state.data?.diff, a = state.data?.audit
  return html`<${Modal} title=${`Обновление ${st.id}: ${st.version || '—'} → ${st.available_version || '?'}`} onClose=${onClose} wide>
    ${state.loading ? html`<${Loading}/>` : state.error ? html`<${ErrorNotice} error=${state.error}/>` : html`
      ${d.downgrade && html`<${Notice} tone="warn">Это понижение версии.<//>`}
      <p class="muted small">Дайджест <code>${short(d.current_digest)}</code> → <code>${short(d.available_digest)}</code>
        ${d.wordlists_changed && ' · словари изменены'}${d.exceptions_changed && ' · исключения изменены'}</p>
      <div class="diff-grid">
        <${DiffList} title="Добавлены правила" items=${d.added_rules} tone="add"/>
        <${DiffList} title="Удалены правила" items=${d.removed_rules} tone="del"/>
        <${DiffList} title="Изменены правила" items=${d.changed_rules} tone="chg"/>
        <${DiffList} title="Добавлены группы" items=${d.added_groups} tone="add"/>
        <${DiffList} title="Удалены группы" items=${d.removed_groups} tone="del"/>
        <${DiffList} title="Изменены группы" items=${d.changed_groups} tone="chg"/>
      </div>
      ${!d.added_rules?.length && !d.removed_rules?.length && !d.changed_rules?.length && html`<${Notice}>Правила не изменились.<//>`}
      ${a && html`<h3>Конфликты после обновления</h3><${AuditKpis} audit=${a}/>${a.summary?.critical_count > 0 && html`<${Notice} tone="danger">Обновление вносит критичные конфликты.<//>`}<${AuditTables} audit=${a} playable=${false}/>`}
      ${can('rulesets.apply') && html`<div class="row-actions" style="margin-top: .85rem">
        <button type="button" class=${'btn ' + (a?.summary?.critical_count ? 'danger' : 'primary')} disabled=${m.busy} onClick=${apply}>Применить ${st.available_version || ''}</button>
        <button type="button" class="btn" onClick=${onClose}>Отмена</button>
      </div>`}
      <${ErrorNotice} error=${m.error}/>`}
  <//>`
}

function Card({ item, reload }) {
  const sub = item.subscription || {}, st = item.status || { id: sub.id }
  const [preview, setPreview] = useState(false)
  const [editing, setEditing] = useState(false)
  const [confirm, setConfirm] = useState('')
  const m = useMutation()
  const control = can('rulesets.upsert')
  const update = st.available_digest && st.available_digest !== st.current_digest
  const run = async (op, body, query) => { try { await m.run(op, body, query); setConfirm(''); reload() } catch { /* shown */ } }
  return html`<article class=${'ruleset-card' + (sub.enabled ? '' : ' idle') + (update ? ' has-update' : '')}>
    <header>
      <div><h3>${st.name || sub.id}</h3>${st.name && st.name !== sub.id && html`<code class="muted small">${sub.id}</code>`}</div>
      <span class="spacer"></span>
      ${control && html`<${Toggle} checked=${sub.enabled} disabled=${m.busy} label="Включён" onChange=${v => run('rulesets.upsert', { subscription: { ...sub, enabled: v } })}/>`}
    </header>
    <div class="badges">
      <span class="badge">${sub.type === 'local' ? 'На сервере' : 'По ссылке'}</span>
      ${st.version && html`<span class="badge accent">v${st.version}</span>`}
      ${sub.auto_apply && html`<span class="badge info">автообновление</span>`}
      ${sub.token_env && html`<span class="badge ok" title="Авторизация через переменную окружения сервера">token: ${sub.token_env}</span>`}
    </div>
    <dl class="kv compact">
      <div><dt>Правил / групп</dt><dd>${formatCount(st.rule_count)} / ${formatCount(st.group_count)}</dd></div>
      <div><dt>Проверено</dt><dd>${st.last_check_at ? formatStamp(st.last_check_at) : '—'}${sub.type !== 'local' && html` <span class="muted small">· ${intervalLabel(sub.update_interval)}</span>`}</dd></div>
      <div><dt>Дайджест</dt><dd class="mono small" title=${st.current_digest}>${short(st.current_digest)}</dd></div>
      <div><dt>Источник</dt><dd class="mono small truncate" title=${sub.url || sub.path}>${sub.url || sub.path || '—'}</dd></div>
    </dl>
    ${st.last_error && html`<${Notice} tone="danger" role="alert">${st.last_error}<//>`}
    ${update && html`<div class="update-banner"><strong>Доступно обновление ${st.available_version ? 'v' + st.available_version : short(st.available_digest)}</strong>
      <button type="button" class="btn small" onClick=${() => setPreview(true)}>Предпросмотр diff и конфликтов</button>
      ${can('rulesets.apply') && html`<button type="button" class="btn small primary" disabled=${m.busy} onClick=${() => run('rulesets.apply', { id: sub.id, expected_digest: st.available_digest })}>Применить</button>`}</div>`}
    <footer class="row-actions">
      ${can('rulesets.check') && sub.type !== 'local' && html`<button type="button" class="btn small" disabled=${m.busy} onClick=${() => run('rulesets.check', { id: sub.id })}>Проверить</button>`}
      ${st.previous_digest && can('rulesets.rollback') && (confirm === 'rollback'
        ? html`<button type="button" class="btn small danger" disabled=${m.busy} onClick=${() => run('rulesets.rollback', { id: sub.id })}>Откатить к ${short(st.previous_digest)}?</button>`
        : html`<button type="button" class="btn small" onClick=${() => setConfirm('rollback')}>Откатить</button>`)}
      ${control && html`<button type="button" class="btn small" onClick=${() => setEditing(true)}>Настроить</button>`}
      <span class="spacer"></span>
      ${can('rulesets.delete') && (confirm === 'delete'
        ? html`<button type="button" class="btn small danger" disabled=${m.busy} onClick=${() => run('rulesets.delete', { id: sub.id }, { id: sub.id })}>Удалить подписку?</button>`
        : html`<button type="button" class="btn small" onClick=${() => setConfirm('delete')}>Удалить</button>`)}
    </footer>
    <${ErrorNotice} error=${m.error}/>
    ${preview && html`<${Preview} item=${item} onClose=${() => setPreview(false)} onApplied=${() => { setPreview(false); reload() }}/>`}
    ${editing && html`<${Modal} title=${`Настройки набора «${st.name || sub.id}»`} onClose=${() => setEditing(false)} wide><${SubscriptionForm} initial=${sub} onClose=${() => setEditing(false)} onSaved=${() => { setEditing(false); reload() }}/><//>`}
  </article>`
}

export function RuleSets({ embedded = false, onChanged }) {
  const [tick, setTick] = useState(0)
  const [adding, setAdding] = useState(false)
  const [checked, setChecked] = useState(null)
  const list = useApi('rulesets.list', {}, tick)
  const m = useMutation()
  const reload = () => { setTick(t => t + 1); onChanged?.() }
  const checkAll = async () => {
    try { await m.run('rulesets.check', {}); setChecked(new Date().toISOString()); reload() } catch { /* shown */ }
  }
  const items = list.data?.items || []
  const updates = items.filter(i => i.status?.available_digest && i.status.available_digest !== i.status.current_digest).length
  const content = html`
    <header class="page-head">
      <div><h1>Наборы правил</h1>
        <p class="muted">Подключённые YAML-репозитории и локальные наборы правил.</p></div>
      ${can('rulesets.check') && html`<button type="button" class="btn" disabled=${m.busy} onClick=${checkAll}>${m.busy ? 'Проверка…' : 'Проверить обновления'}</button>`}
      ${can('rulesets.upsert') && html`<button type="button" class="btn primary" onClick=${() => setAdding(true)}>+ Подключить набор</button>`}
    </header>
    <${ErrorNotice} error=${m.error}/>
    ${checked && !m.error && html`<${Notice} tone=${updates ? 'warn' : 'ok'}>${updates ? `Доступно обновлений: ${updates}.` : 'Все наборы актуальны.'}<//>`}
    ${list.error ? html`<${ErrorNotice} error=${list.problem || list.error}/>` : !list.data ? html`<${Loading}/>`
      : !items.length ? html`<${Notice}>Пока нет подключённых наборов правил.<//>`
      : html`<div class="ruleset-grid">${items.map(i => html`<${Card} key=${i.subscription?.id} item=${i} reload=${reload}/>`)}</div>`}
    ${adding && html`<${Modal} title="Подключить набор правил" onClose=${() => setAdding(false)} wide>
      <${SubscriptionForm} onClose=${() => setAdding(false)} onSaved=${(close = true) => { if (close) setAdding(false); reload() }}/><//>`}`
  return embedded ? html`<div class="rules-subview">${content}</div>` : html`<section class="page wide">${content}</section>`
}
