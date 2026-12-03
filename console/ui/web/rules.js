// #/rules — grouped rules catalog with group- and rule-level action
// (Enforce / Observe / Off) and mask mode (Token / Alias / Redact) switches
// with an optional TTL, plus the health & conflicts tab.
import { useState } from './vendor/preact-htm.js'
import { html, href, parseRoute, useApi, useMutation, can, TriSwitch, MaskSwitch, uniform, ErrorNotice, Notice, Loading, formatCount, formatLeft, formatStamp, ttlOptions,
  categoryLabels, actionTitles, maskLabels, maskModes } from './lib.js'
import { useCursorList, MoreButton } from './flows.js'
import { FoundValue, Replacement } from './findings.js'
import { HealthTab } from './health.js'

const tierTone = { structured: 'ok', vendor: 'accent', contextual: 'info', generic: 'muted' }
export const TierBadge = ({ tier }) => tier ? html`<span class=${'badge ' + (tierTone[tier] || 'muted')} title="Уровень приоритета правила">${tier}</span>` : null
const SourceBadge = ({ r }) => r.custom ? html`<span class="badge accent">Custom</span>` : r.ruleset_id ? html`<span class="tag mono" title="Набор правил">${r.ruleset_id}</span>` : html`<span class="tag">встроенное</span>`

function setQuery(query, changes) {
  const q = new URLSearchParams(query)
  for (const [k, v] of Object.entries(changes)) v ? q.set(k, v) : q.delete(k)
  location.hash = href(parseRoute().parts.length ? parseRoute().parts : ['rules'], q)
}

// OverrideNote marks a manual action or mask mode override and its TTL.
export function OverrideNote({ o, restore, what = 'Действие' }) {
  if (!o) return null
  return html`<span class="override" title=${restore ? 'После истечения: ' + restore : what + ' переопределено вручную'}>
    ✎ ${what.toLowerCase()} ${o.expires_at ? 'на ' + formatLeft(o.expires_at) : 'вручную'}</span>`
}

function Bar({ counts }) {
  const t = counts?.total || 0
  if (!t) return null
  const w = n => (n / t * 100) + '%'
  return html`<div class="stack-bar" title=${`enforce ${counts.enforce} · observe ${counts.observe} · off ${counts.disabled}`}>
    <span class="seg-enforce" style=${{ width: w(counts.enforce) }}></span><span class="seg-observe" style=${{ width: w(counts.observe) }}></span>
  </div>`
}

// RuleControls are a rule's action and mask mode switches with a reset of
// whatever the console overrides.
export function RuleControls({ r, control, busy, onAction, onMask, onReset }) {
  const overridden = r.override || r.mask_override
  if (!control) {
    return html`<div class="rule-switch"><span class=${'badge act-' + r.effective_action}>${actionTitles[r.effective_action]}</span>
      <span class=${'badge mask-' + r.mask_mode} title="Режим маскирования">${maskLabels[r.mask_mode] || r.mask_mode}</span></div>`
  }
  return html`<div class="rule-switch">
    <${TriSwitch} value=${r.effective_action} disabled=${busy} inherited=${!r.override} onChange=${a => onAction(r, a)} label=${'Действие правила ' + r.id}/>
    <${MaskSwitch} value=${r.mask_mode} allowed=${r.mask_modes} disabled=${busy} inherited=${!r.mask_override} onChange=${m => onMask(r, m)}
      label=${'Маскирование правила ' + r.id} hint=${{ alias: 'У правила нет пула или генератора псевдонимов', token: 'Структура не маскируется маркером' }}/>
    ${overridden && html`<button type="button" class="link small" disabled=${busy} onClick=${() => onReset(r)} title="Вернуть действие и режим маскирования из каталога">сбросить</button>`}
  </div>`
}

function RuleRow({ r, control, busy, onAction, onMask, onReset }) {
  const tags = (r.tags || []).filter(t => !(r.entity_types || []).includes(t))
  return html`<li class=${'rule-row act-' + r.effective_action}>
    <div class="rule-title"><a href=${href(['rules', r.id])}><strong>${r.title || r.id}</strong></a>${r.title && html` <code class="muted small">${r.id}</code>`}
      ${!r.has_examples && html`<span class="badge warn" title="У правила нет примеров">без примеров</span>`}
      <div class="small rule-meta"><${TierBadge} tier=${r.tier}/> <${SourceBadge} r=${r}/>
        ${(r.entity_types || []).map(t => html`<span class="tag mono entity" title="Тип сущности">${t}</span>`)}
        ${tags.map(t => html`<span class="tag" title="Тег">#${t}</span>`)}
        <${OverrideNote} o=${r.override} restore=${actionTitles[r.override?.restore_action]}/>
        <${OverrideNote} o=${r.mask_override} restore=${maskLabels[r.mask_override?.restore_mask_mode]} what="Маскирование"/></div></div>
    <span class="num hits" title="Срабатываний за 24 ч">${formatCount(r.hits || 0)}</span>
    <${RuleControls} r=${r} control=${control} busy=${busy} onAction=${onAction} onMask=${onMask} onReset=${onReset}/>
    <nav class="links small">
      <a href=${href(['rules', r.id])}>Правило</a><a href=${href(['flows'], { rule: r.id })}>Срабатывания</a>
      ${can('rules.playground') && html`<a href=${href(['playground'], { rules: r.id })}>Playground</a>`}
      ${r.custom && can('builder.save') && html`<a href=${href(['rules', 'builder'], { id: r.id })}>Редактировать в конструкторе</a><a href=${href(['rules', 'builder'], { copy: r.id })}>Дублировать</a>`}
    </nav>
  </li>`
}

// groupState is what a group card shows: the shared action and mask mode of
// its rules, or null with the split when they differ.
export function groupState(g) {
  const c = g.counts || {}, mc = g.mask_counts || {}
  const total = c.total || 0
  const actions = { enforce: c.enforce || 0, observe: c.observe || 0, disabled: c.disabled || 0 }
  const masks = { token: mc.token || 0, alias: mc.alias || 0, redact: mc.redact || 0 }
  return { action: uniform(actions, total), actions, mask: uniform(masks, total), masks, allowed: maskModes.filter(m => m !== 'alias' || mc.alias_capable > 0) }
}

function GroupCard({ g, rules, open, onToggle, control, onGroupAction, onGroupMask, onRuleAction, onRuleMask, onRuleReset, busy }) {
  const active = (g.counts?.enforce || 0) + (g.counts?.observe || 0)
  const st = groupState(g)
  const groupControl = control && !!g.id
  return html`<article class=${'group-card' + (open ? ' open' : '') + ' act-' + (st.action || 'mixed')} data-group=${g.id}>
    <header>
      <div class="group-title"><h3>${g.title || g.id}</h3>
        <div class="small"><span class=${'pill cat-' + (g.category || '').toLowerCase()}>${categoryLabels[g.category] || g.category || '—'}</span>
          ${g.ruleset_id && html` <span class="tag mono">${g.ruleset_id}</span>`}
          <${OverrideNote} o=${g.override} restore=${actionTitles[g.override?.restore_action]}/>
          <${OverrideNote} o=${g.mask_override} restore=${maskLabels[g.mask_override?.restore_mask_mode]} what="Маскирование"/></div></div>
      <div class="group-stats"><span class="big">${formatCount(active)}<span class="muted">/${formatCount(g.counts?.total || rules.length)}</span></span>
        <span class="muted small">${formatCount(g.hits || 0)} за 24 ч</span></div>
    </header>
    ${g.description && html`<p class="muted small desc">${g.description}</p>`}
    <${Bar} counts=${g.counts}/>
    <footer>
      <div class="group-controls">
        ${!g.id ? html`<span class="muted small">Правила без группы переключаются по одному</span>` : groupControl ? html`<${TriSwitch} value=${st.action} mixed=${st.actions} disabled=${busy} inherited=${!g.override} onChange=${a => onGroupAction(g, a)} label=${'Действие группы ' + (g.title || g.id)}/>
          ${g.override && html`<button type="button" class="link small" disabled=${busy} onClick=${() => onGroupAction(g, '')}>сбросить</button>`}`
          : html`<span class=${'badge act-' + (st.action || 'mixed')}>${st.action ? actionTitles[st.action] : 'Смешанно'}</span>`}
        ${g.id && (groupControl ? html`<span class="mask-control"><${MaskSwitch} value=${st.mask} mixed=${st.masks} allowed=${st.allowed} disabled=${busy} inherited=${!g.mask_override}
            onChange=${m => onGroupMask(g, m)} label=${'Маскирование группы ' + (g.title || g.id)} hint=${{ alias: 'В группе нет правил с пулом или генератором псевдонимов' }}/>
          ${g.mask_override && html`<button type="button" class="link small" disabled=${busy} onClick=${() => onGroupMask(g, '')}>сбросить</button>`}</span>`
          : html`<span class=${'badge mask-' + (st.mask || 'mixed')}>${st.mask ? maskLabels[st.mask] : 'Смешанно'}</span>`)}
      </div>
      <span class="spacer"></span>
      <button type="button" class="btn small" aria-expanded=${open} onClick=${onToggle}>${open ? 'Свернуть' : `Раскрыть правила (${rules.length})`}</button>
    </footer>
    ${open && html`<ul class="rule-list">${rules.map(r => html`<${RuleRow} key=${r.id} r=${r} control=${control} busy=${busy}
      onAction=${onRuleAction} onMask=${onRuleMask} onReset=${onRuleReset}/>`)}</ul>`}
  </article>`
}

function Catalog({ query }) {
  const [tick, setTick] = useState(0)
  const [opened, setOpened] = useState(() => new Set(query.get('group') ? [query.get('group')] : []))
  const [closed, setClosed] = useState(() => new Set())
  const [ttl, setTTL] = useState(0)
  const [reason, setReason] = useState('')
  const [saved, setSaved] = useState('')
  const catalog = useApi('rules.catalog', {}, tick)
  const m = useMutation()
  const control = can('rules.action')
  const search = query.get('q') || '', category = query.get('category') || '', state = query.get('state') || '', source = query.get('source') || ''
  const customOnly = query.get('custom') === '1', withHits = query.get('hits') === '1'
  const ttlLabel = ttl ? ` на ${ttlOptions.find(([v]) => v === ttl)[1]}` : ''
  const change = async (op, body, label, timed) => {
    setSaved('')
    try { await m.run(op, { ...body, ttl_seconds: timed && ttl ? ttl : undefined, reason }); setSaved(label + (timed ? ttlLabel : '')); setTick(t => t + 1) } catch { /* shown */ }
  }
  const onGroupAction = (g, action) => change('rules.group_action', { group: g.id, action }, `Группа «${g.title || g.id}»: ${action ? actionTitles[action] : 'действие по умолчанию'}`, !!action)
  const onGroupMask = (g, mask_mode) => change('rules.group_mask', { group: g.id, mask_mode }, `Группа «${g.title || g.id}»: маскирование ${mask_mode ? maskLabels[mask_mode] : 'по умолчанию'}`, !!mask_mode)
  const onRuleAction = (r, action) => change('rules.action', { rules: [r.id], action }, `Правило ${r.id}: ${action ? actionTitles[action] : 'действие по умолчанию'}`, !!action)
  const onRuleMask = (r, mask_mode) => change('rules.mask', { rules: [r.id], mask_mode }, `Правило ${r.id}: маскирование ${mask_mode ? maskLabels[mask_mode] : 'по умолчанию'}`, !!mask_mode)
  const onRuleReset = async r => {
    setSaved('')
    try {
      if (r.override) await m.run('rules.action', { rules: [r.id], action: '', reason })
      if (r.mask_override) await m.run('rules.mask', { rules: [r.id], mask_mode: '', reason })
      setSaved(`Правило ${r.id}: как в каталоге`); setTick(t => t + 1)
    } catch { /* shown */ }
  }
  if (catalog.error) return html`<${ErrorNotice} error=${catalog.problem || catalog.error}/>`
  if (!catalog.data) return html`<${Loading}/>`
  const d = catalog.data
  const q = search.trim().toLowerCase()
  const match = r => (!q || [r.id, r.title, r.description, ...(r.tags || []), ...(r.entity_types || [])].some(x => x?.toLowerCase().includes(q))) &&
    (!category || r.category === category) && (!state || r.effective_action === state) && (!source || (source === 'custom' ? r.custom : r.ruleset_id === source)) &&
    (!customOnly || r.custom) && (!withHits || r.hits > 0)
  const filtering = !!(q || category || state || source || customOnly || withHits)
  const byGroup = new Map()
  for (const r of d.rules) if (match(r)) { const k = r.group || ''; byGroup.set(k, [...(byGroup.get(k) || []), r]) }
  const ungrouped = d.rules.filter(r => !r.group)
  const tally = (list, key) => list.reduce((a, r) => { a[r[key]] = (a[r[key]] || 0) + 1; return a }, {})
  const loose = { id: '', title: 'Без группы', counts: { total: ungrouped.length, enforce: 0, observe: 0, disabled: 0, ...tally(ungrouped, 'effective_action') },
    mask_counts: { token: 0, alias: 0, redact: 0, ...tally(ungrouped, 'mask_mode'), alias_capable: ungrouped.filter(r => r.alias_capable).length },
    hits: ungrouped.reduce((n, r) => n + (r.hits || 0), 0) }
  const groups = [...d.groups, ...(byGroup.has('') ? [loose] : [])]
    .filter(g => byGroup.has(g.id) || (!filtering && g.id))
  const sources = [...new Set(d.rules.map(r => r.ruleset_id).filter(Boolean))]
  // A filter opens every group it matches; a group the user closed stays closed.
  const isOpen = g => !closed.has(g.id) && (opened.has(g.id) || filtering)
  const setOpen = (ids, open) => {
    const o = new Set(opened), c = new Set(closed)
    for (const id of ids) { if (open) { o.add(id); c.delete(id) } else { o.delete(id); c.add(id) } }
    setOpened(o); setClosed(c)
  }
  const allOpen = groups.length > 0 && groups.every(isOpen)
  const totals = d.rules.reduce((a, r) => { a[r.effective_action] = (a[r.effective_action] || 0) + 1; return a }, {})
  return html`
    <div class="toolbar flat" role="search">
      <input type="search" class="grow" placeholder="Поиск: id, название, тег, тип сущности…" aria-label="Поиск правил" value=${search} onInput=${e => setQuery(query, { q: e.currentTarget.value })}/>
      <select value=${category} onChange=${e => setQuery(query, { category: e.currentTarget.value })} aria-label="Категория">
        <option value="">Все категории</option>${Object.entries(categoryLabels).map(([k, l]) => html`<option value=${k}>${l}</option>`)}</select>
      <select value=${state} onChange=${e => setQuery(query, { state: e.currentTarget.value })} aria-label="Состояние">
        <option value="">Любое состояние</option>${Object.entries(actionTitles).map(([k, l]) => html`<option value=${k}>${l}</option>`)}</select>
      <select value=${source} onChange=${e => setQuery(query, { source: e.currentTarget.value })} aria-label="Источник">
        <option value="">Все источники</option><option value="custom">Custom</option>${sources.map(s => html`<option value=${s}>${s}</option>`)}</select>
      <label class="check"><input type="checkbox" checked=${customOnly} onChange=${e => setQuery(query, { custom: e.currentTarget.checked ? '1' : '' })}/> Только свои</label>
      <label class="check"><input type="checkbox" checked=${withHits} onChange=${e => setQuery(query, { hits: e.currentTarget.checked ? '1' : '' })}/> Со срабатываниями</label>
    </div>
    <div class="catalog-summary">
      <span class="muted small">Правил: ${formatCount(d.rules.length)} · <span class="act-text-enforce">enforce ${formatCount(totals.enforce || 0)}</span> · <span class="act-text-observe">observe ${formatCount(totals.observe || 0)}</span> · off ${formatCount(totals.disabled || 0)} · ревизия #${d.revision}</span>
      <span class="spacer"></span>
      ${control && html`<label class="inline small">Срок переключения <select value=${ttl} onChange=${e => setTTL(Number(e.currentTarget.value))}>${ttlOptions.map(([v, l]) => html`<option value=${v}>${l}</option>`)}</select></label>
        <input type="text" class="reason-inline" placeholder="Причина (необязательно)" aria-label="Причина переключения" value=${reason} onInput=${e => setReason(e.currentTarget.value)}/>`}
      <button type="button" class="btn small" disabled=${!groups.length} onClick=${() => setOpen(groups.map(g => g.id), !allOpen)}>${allOpen ? 'Свернуть все' : 'Раскрыть все'}</button>
    </div>
    <${ErrorNotice} error=${m.error}/>
    ${saved && !m.error && html`<${Notice} tone="ok">${saved}.<//>`}
    ${!groups.length ? html`<${Notice}>Под фильтр ничего не попало.<//>` : html`<div class="group-grid">
      ${groups.map(g => html`<${GroupCard} key=${g.id} g=${g} rules=${byGroup.get(g.id) || []} open=${isOpen(g)} onToggle=${() => setOpen([g.id], !isOpen(g))}
        control=${control} busy=${m.busy} onGroupAction=${onGroupAction} onGroupMask=${onGroupMask}
        onRuleAction=${onRuleAction} onRuleMask=${onRuleMask} onRuleReset=${onRuleReset}/>`)}
    </div>`}`
}

export function RulesCatalog({ query }) {
  const tab = query.get('tab') === 'health' ? 'health' : 'catalog'
  return html`<section class="page wide rules-page">
    <header class="page-head"><div><h1>Правила</h1><p class="muted">Каталог по доменам: группы, правила, переключения и здоровье.</p></div>
      <span class="spacer"></span>
      ${can('builder.save') && html`<a class="btn primary" href=${href(['rules', 'builder'])}>+ Создать правило</a>`}</header>
    <nav class="tabs inner" aria-label="Разделы правил">
      <a href=${href(['rules'])} aria-current=${tab === 'catalog' ? 'page' : null}>Группы и правила</a>
      <a href=${href(['rules'], { tab: 'health' })} aria-current=${tab === 'health' ? 'page' : null}>Здоровье и конфликты</a>
    </nav>
    ${tab === 'health' ? html`<${HealthTab}/>` : html`<${Catalog} query=${query}/>`}
  </section>`
}

export function RuleHits({ rule, query, selected }) {
  const size = 50
  const list = useCursorList('journal.hits', { rule, limit: size })
  return html`
    <div class="toolbar"><h2 class="toolbar-title">Срабатывания правила <code>${rule}</code></h2><span class="spacer"></span>
      <a class="btn" href=${href(['rules', rule])}>Аналитика</a><a class="btn" href="#/rules">Все правила</a></div>
    <div class="table-scroll">
      <table class="grid compact">
        <thead><tr><th>Обмен</th><th>Тип</th><th>Направление</th><th>Найдено</th><th>Подмена</th><th>Поле</th></tr></thead>
        <tbody>${list.items.map(h => {
          const link = href(['flows', h.flow_id, 'findings', h.id], query)
          return html`<tr key=${h.flow_id + h.id} class=${h.flow_id === selected ? 'selected' : ''} onClick=${() => { location.hash = link }}>
            <td><a class="mono" href=${link} onClick=${e => e.stopPropagation()}>${h.flow_id.slice(0, 8)}</a></td>
            <td>${h.type}</td><td>${h.direction === 'response' ? 'Ответ' : 'Запрос'}</td>
            <td class="truncate"><${FoundValue} hit=${h}/></td>
            <td><${Replacement} hit=${h}/></td><td class="mono truncate">${h.path || '—'}</td></tr>`
        })}</tbody>
      </table>
      ${list.loading && !list.items.length && html`<${Loading}/>`}
      ${!list.loading && !list.error && !list.items.length && html`<${Notice}>Срабатываний нет.<//>`}
      <${MoreButton} list=${list} size=${size}/>
    </div>`
}

// RuleVersion shows the compiled definition a journal hit was produced by.
export function RuleVersion({ rule, revision }) {
  const v = useApi('journal.rule_version', { rule, revision: revision || '' })
  return html`<section class="page">
    <a class="back" href=${href(['rules', rule])}>← Правило ${rule}</a>
    <h1>Правило <code>${rule}</code></h1>
    <p class="muted">Версия каталога ${revision}. Только для чтения: правила меняются в конструкторе.</p>
    ${v.error ? html`<${ErrorNotice} error=${v.problem || v.error}/>` : !v.data ? html`<${Loading}/>` : html`
      ${v.data.at && html`<p class="muted small">${formatStamp(v.data.at)}</p>`}
      <pre class="code">${v.data.yaml ?? v.data.source ?? JSON.stringify(v.data.rule ?? v.data, null, 2)}</pre>`}
  </section>`
}
