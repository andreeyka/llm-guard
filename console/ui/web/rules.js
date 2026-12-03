// #/rules — Master-Detail rules catalog with group strip, single-line rules
// table, inline exceptions/rulesets/health views, rule hits and version view.
import { useEffect, useState } from './vendor/preact-htm.js'
import { html, href, parseRoute, useApi, useMutation, can, Segmented, uniform, ErrorNotice, Notice, Loading, formatCount, formatStamp,
  categoryLabels, actionLabels, actionTitles, maskLabels, maskModes, maskTitles } from './lib.js'
import { reveal, setReveal, scopes } from './transport.js'
import { useCursorList, MoreButton } from './flows.js'
import { FoundValue, Replacement } from './findings.js'
import { Exceptions } from './exceptions.js'
import { RuleSets } from './rulesets.js'
import { HealthTab } from './health.js'

const tierTone = { structured: 'ok', vendor: 'accent', contextual: 'info', generic: 'muted' }
export const TierBadge = ({ tier }) => tier ? html`<span class=${'badge ' + (tierTone[tier] || 'muted')} title="Уровень приоритета правила">${tier}</span>` : null

const actionRank = { disabled: 0, observe: 1, enforce: 2 }

function setQuery(query, changes) {
  const q = new URLSearchParams(query)
  for (const [k, v] of Object.entries(changes)) v ? q.set(k, v) : q.delete(k)
  location.hash = href(parseRoute().parts.length ? parseRoute().parts : ['rules'], q)
}

// RuleControls renders compact segmented controls for a single rule on RulePage.
export function RuleControls({ r, control, busy, onAction, onMask, onReset }) {
  const overridden = !!(r.override || r.mask_override)
  const allowed = r.mask_modes || maskModes
  if (!control) {
    return html`<div class="rule-switch">
      <span class=${'badge act-' + r.effective_action}>${actionLabels[r.effective_action] || r.effective_action}</span>
      ${r.effective_action === 'enforce' && html`<span class=${'badge mask-' + r.mask_mode} title=${maskTitles[r.mask_mode]}>${maskLabels[r.mask_mode] || r.mask_mode}</span>`}
    </div>`
  }
  return html`<div class="rule-switch">
    <${Segmented} small label=${'Действие правила ' + r.id} value=${r.effective_action} disabled=${busy} onChange=${a => onAction(r, a)}
      options=${[
        ['enforce', html`<span class="seg-dot enforce" aria-hidden="true"></span>${actionLabels.enforce}`, 'enforce', actionTitles.enforce],
        ['observe', html`<span class="seg-dot observe" aria-hidden="true"></span>${actionLabels.observe}`, 'observe', actionTitles.observe],
        ['disabled', actionLabels.disabled, '', actionTitles.disabled],
      ]}/>
    ${r.effective_action === 'enforce'
      ? html`<${Segmented} small label=${'Способ замены правила ' + r.id} value=${r.mask_mode} disabled=${busy} onChange=${m => onMask(r, m)}
          options=${maskModes.map(m => [m, maskLabels[m], { token: 'mask', alias: 'alias', redact: 'redact' }[m],
            allowed.includes(m) ? maskTitles[m] : (m === 'alias' ? 'У правила нет пула или генератора псевдонимов' : 'Структура не маскируется маркером'),
            !allowed.includes(m)])}/>`
      : html`<span class="muted small" title="При режиме «Наблюдать» или «Выкл» подмена не применяется">—</span>`}
    ${overridden && html`<button type="button" class="link small" disabled=${busy} onClick=${() => onReset(r)} title="Сбросить индивидуальное переопределение правила">Как у группы</button>`}
  </div>`
}

// groupState summarizes the shared action and mask mode of a group's rules.
export function groupState(g) {
  const c = g.counts || {}, mc = g.mask_counts || {}
  const total = c.total || 0
  const actions = { enforce: c.enforce || 0, observe: c.observe || 0, disabled: c.disabled || 0 }
  const masks = { token: mc.token || 0, alias: mc.alias || 0, redact: mc.redact || 0 }
  return { action: uniform(actions, total), actions, mask: uniform(masks, total), masks, allowed: maskModes.filter(m => m !== 'alias' || mc.alias_capable > 0) }
}

function ActionDropdown({ r, group, open, onToggle, onClose, onAction, disabled }) {
  const act = r.effective_action
  const fallback = group.override || (actionRank[group.effective_action] < actionRank[r.default_action] ? group.effective_action : r.default_action) || 'enforce'
  return html`<div class="dd" onClick=${e => e.stopPropagation()}>
    <button type="button" class=${'dd-trigger act-' + act + (r.override ? ' overridden' : '')}
      aria-haspopup="menu" aria-expanded=${open} disabled=${disabled} onClick=${onToggle}
      title=${r.override ? 'Переопределено вручную на правиле' : 'Наследуется от группы'}>
      <span class="dd-label"><span class="dd-dot" aria-hidden="true"></span><span>${actionLabels[act] || act}</span></span>
      <span class="subtle" aria-hidden="true">▾</span>
    </button>
    ${open && html`<div class="dd-menu" role="menu" aria-label=${'Действие для ' + r.id}>
      ${['enforce', 'observe', 'disabled'].map(a => html`<button type="button" role="menuitemradio" aria-checked=${act === a}
        class=${'dd-item' + (act === a ? ' active' : '')} onClick=${() => { onClose(); if (a !== act || !r.override) onAction(r, a) }}>
        <span class=${'dd-dot act-' + a} aria-hidden="true"></span><span>${actionLabels[a]}</span>
      </button>`)}
      ${r.override && html`<div class="dd-sep"></div>
        <button type="button" role="menuitem" class="dd-item" onClick=${() => { onClose(); onAction(r, '') }}>
          Как у группы (${actionLabels[fallback] || fallback})
        </button>`}
    </div>`}
  </div>`
}

function MaskDropdown({ r, group, open, onToggle, onClose, onMask, disabled }) {
  if (r.effective_action !== 'enforce') {
    return html`<div class="muted small" title="Подмена не применяется, пока правило не в режиме «Маскировать»">—</div>`
  }
  const mode = r.mask_mode || 'token'
  const allowed = r.mask_modes || maskModes
  const inheritedMode = group.mask_mode && allowed.includes(group.mask_mode) ? group.mask_mode : (r.default_mask_mode || 'token')
  return html`<div class="dd" onClick=${e => e.stopPropagation()}>
    <button type="button" class=${'dd-trigger mask-' + mode + (r.mask_override ? ' overridden' : '')}
      aria-haspopup="menu" aria-expanded=${open} disabled=${disabled} onClick=${onToggle}
      title=${r.mask_override ? 'Способ замены переопределён вручную' : 'Наследуется от группы'}>
      <span class="dd-label"><span>${maskLabels[mode] || mode}</span></span>
      <span class="subtle" aria-hidden="true">▾</span>
    </button>
    ${open && html`<div class="dd-menu" role="menu" aria-label=${'Способ замены для ' + r.id}>
      ${maskModes.map(m => {
        const ok = allowed.includes(m)
        const hint = ok ? maskTitles[m] : (m === 'alias' ? 'У правила нет пула или генератора псевдонимов' : 'Структура не маскируется маркером')
        return html`<button type="button" role="menuitemradio" aria-checked=${mode === m} disabled=${!ok} title=${hint}
          class=${'dd-item' + (mode === m ? ' active' : '')} onClick=${() => { onClose(); if (ok && (m !== mode || !r.mask_override)) onMask(r, m) }}>
          <span class=${'dd-dot mask-' + m} aria-hidden="true"></span><span>${maskLabels[m]}</span>
        </button>`
      })}
      ${r.mask_override && html`<div class="dd-sep"></div>
        <button type="button" role="menuitem" class="dd-item" onClick=${() => { onClose(); onMask(r, '') }}>
          Как у группы (${maskLabels[inheritedMode] || inheritedMode})
        </button>`}
    </div>`}
  </div>`
}

function MoreMenu({ r, open, onToggle, onClose }) {
  return html`<div class="dd" onClick=${e => e.stopPropagation()}>
    <button type="button" class="icon" aria-label=${'Ещё действия для ' + r.id} aria-haspopup="menu" aria-expanded=${open} onClick=${onToggle}>⋯</button>
    ${open && html`<div class="dd-menu" role="menu">
      <a class="dd-item" role="menuitem" href=${href(['rules', r.id])} onClick=${onClose}>Аналитика и примеры</a>
      <a class="dd-item" role="menuitem" href=${href(['flows'], { rule: r.id })} onClick=${onClose}>Срабатывания в обменах</a>
      ${can('rules.playground') && html`<a class="dd-item" role="menuitem" href=${href(['playground'], { rules: r.id })} onClick=${onClose}>Открыть в «Проверке»</a>`}
      ${r.custom && can('builder.save') && html`<div class="dd-sep"></div>
        <a class="dd-item" role="menuitem" href=${href(['rules', 'builder'], { id: r.id })} onClick=${onClose}>Редактировать</a>
        <a class="dd-item" role="menuitem" href=${href(['rules', 'builder'], { copy: r.id })} onClick=${onClose}>Дублировать</a>`}
    </div>`}
  </div>`
}

function RuleRow({ r, group, control, busy, openMenu, setOpenMenu, onAction, onMask }) {
  const overridden = !!(r.override || r.mask_override)
  const toggle = kind => setOpenMenu(prev => prev === `${r.id}:${kind}` ? null : `${r.id}:${kind}`)
  const close = () => setOpenMenu(null)
  return html`<div class=${'r-row act-' + r.effective_action} role="row">
    <div class="r-info">
      <a class="r-title" href=${href(['rules', r.id])} title=${r.description || r.title || r.id}>${r.title || r.id}</a>
      ${r.title && r.title !== r.id && html`<span class="r-id" title=${r.id}>${r.id}</span>`}
      ${overridden && html`<span class="r-custom-tag" title="Переопределено вручную на правиле">своё</span>`}
    </div>
    <div class="muted small tnum" title="Срабатываний за 24 ч">${formatCount(r.hits || 0)}</div>
    ${control
      ? html`<${ActionDropdown} r=${r} group=${group} open=${openMenu === `${r.id}:action`} onToggle=${() => toggle('action')} onClose=${close} onAction=${onAction} disabled=${busy}/>`
      : html`<div><span class=${'badge act-' + r.effective_action}>${actionLabels[r.effective_action] || r.effective_action}</span></div>`}
    ${control
      ? html`<${MaskDropdown} r=${r} group=${group} open=${openMenu === `${r.id}:mask`} onToggle=${() => toggle('mask')} onClose=${close} onMask=${onMask} disabled=${busy}/>`
      : html`<div>${r.effective_action === 'enforce'
          ? html`<span class=${'badge mask-' + r.mask_mode}>${maskLabels[r.mask_mode] || r.mask_mode}</span>`
          : html`<span class="muted small">—</span>`}</div>`}
    <${MoreMenu} r=${r} open=${openMenu === `${r.id}:more`} onToggle=${() => toggle('more')} onClose=${close}/>
  </div>`
}

function GroupStrip({ group, rules, control, busy, onGroupAction, onGroupMask }) {
  if (group._ungrouped) {
    return html`<div class="policy-strip"><span class="policy-strip-note">Правила без группы переключаются по одному.</span></div>`
  }
  const act = group.effective_action || 'enforce'
  const enforcingRules = rules.filter(r => r.effective_action === 'enforce')
  const uniformMask = uniform(enforcingRules.reduce((a, r) => { a[r.mask_mode] = (a[r.mask_mode] || 0) + 1; return a }, {}), enforcingRules.length)
  const maskValue = group.mask_mode || uniformMask
  const aliasCapable = (group.mask_counts?.alias_capable || 0) > 0
  return html`<div class="policy-strip">
    <div class="policy-strip-group">
      <span class="policy-strip-label" id="group-action-label">Вся группа:</span>
      <${Segmented} small labelledBy="group-action-label" value=${act} disabled=${!control || busy} onChange=${a => onGroupAction(group, a)}
        options=${[
          ['enforce', html`<span class="seg-dot enforce" aria-hidden="true"></span>${actionLabels.enforce}`, 'enforce', actionTitles.enforce],
          ['observe', html`<span class="seg-dot observe" aria-hidden="true"></span>${actionLabels.observe}`, 'observe', actionTitles.observe],
          ['disabled', actionLabels.disabled, '', actionTitles.disabled],
        ]}/>
    </div>
    <span class="policy-strip-sep" aria-hidden="true"></span>
    ${act === 'enforce' ? html`<div class="policy-strip-group">
      <span class="policy-strip-label" id="group-mask-label">Чем заменять:</span>
      <${Segmented} small labelledBy="group-mask-label" value=${maskValue} disabled=${!control || busy} onChange=${m => onGroupMask(group, m)}
        options=${[
          ['token', maskLabels.token, 'mask', maskTitles.token],
          ['alias', maskLabels.alias, 'alias', aliasCapable ? maskTitles.alias : 'В группе нет правил с пулом или генератором псевдонимов', !aliasCapable],
          ['redact', maskLabels.redact, 'redact', maskTitles.redact],
        ]}/>
    </div>` : act === 'observe'
      ? html`<span class="policy-strip-note">Только запись в журнал — текст провайдеру не меняется</span>`
      : html`<span class="policy-strip-note">Правила группы отключены и не проверяют трафик</span>`}
  </div>`
}

export function RulesCatalog({ query, onChanged }) {
  const [tick, setTick] = useState(0)
  const [openMenu, setOpenMenu] = useState(null)
  const catalog = useApi('rules.catalog', {}, tick)
  const exceptions = useApi(can('exceptions.list') ? 'exceptions.list' : null, {}, tick)
  const rulesets = useApi(can('rulesets.list') ? 'rulesets.list' : null, {}, tick)
  const m = useMutation()
  const control = can('rules.action')

  useEffect(() => {
    if (!openMenu) return
    const close = () => setOpenMenu(null)
    const onKey = e => { if (e.key === 'Escape') close() }
    addEventListener('click', close)
    addEventListener('keydown', onKey)
    return () => { removeEventListener('click', close); removeEventListener('keydown', onKey) }
  }, [openMenu])

  const refreshAll = () => { setTick(t => t + 1); onChanged?.() }
  const runChange = async (op, body) => {
    setOpenMenu(null)
    try { await m.run(op, body); refreshAll() } catch { /* shown via ErrorNotice */ }
  }
  const onGroupAction = (g, action) => runChange('rules.group_action', { group: g.id, action })
  const onGroupMask = (g, mask_mode) => runChange('rules.group_mask', { group: g.id, mask_mode })
  const onRuleAction = (r, action) => runChange('rules.action', { rules: [r.id], action })
  const onRuleMask = (r, mask_mode) => runChange('rules.mask', { rules: [r.id], mask_mode })

  const viewParam = query.get('view') || (query.get('tab') === 'health' ? 'health' : '')
  const view = ['exceptions', 'rulesets', 'health'].includes(viewParam) ? viewParam : ''
  const search = query.get('q') || ''
  const customOnly = query.get('custom') === '1'
  const q = search.trim().toLowerCase()
  const filtering = !!(q || customOnly)

  const excItems = exceptions.data?.items || []
  const rsItems = rulesets.data?.items || []
  const updates = rsItems.filter(i => i.status?.available_digest && i.status.available_digest !== i.status.current_digest).length

  if (catalog.error) return html`<section class="page wide"><${ErrorNotice} error=${catalog.problem || catalog.error}/></section>`
  if (!catalog.data) return html`<section class="page wide"><${Loading}/></section>`

  const d = catalog.data
  const match = r => (!q || [r.id, r.title, r.description, ...(r.tags || []), ...(r.entity_types || [])].some(x => x?.toLowerCase().includes(q))) &&
    (!customOnly || r.custom)

  const allByGroup = new Map()
  const matchedByGroup = new Map()
  for (const r of d.rules) {
    const gid = r.group || '__ungrouped'
    allByGroup.set(gid, [...(allByGroup.get(gid) || []), r])
    if (match(r)) matchedByGroup.set(gid, [...(matchedByGroup.get(gid) || []), r])
  }

  const ungrouped = allByGroup.get('__ungrouped') || []
  const tally = (list, key) => list.reduce((a, r) => { a[r[key]] = (a[r[key]] || 0) + 1; return a }, {})
  const groups = [...d.groups]
  if (ungrouped.length > 0) {
    groups.push({
      id: '__ungrouped',
      _ungrouped: true,
      title: 'Без группы',
      description: 'Правила без группы переключаются по одному.',
      counts: { total: ungrouped.length, enforce: 0, observe: 0, disabled: 0, ...tally(ungrouped, 'effective_action') },
      mask_counts: { token: 0, alias: 0, redact: 0, ...tally(ungrouped, 'mask_mode'), alias_capable: ungrouped.filter(r => r.alias_capable).length },
      hits: ungrouped.reduce((n, r) => n + (r.hits || 0), 0),
    })
  }

  const visibleGroups = filtering ? groups.filter(g => (matchedByGroup.get(g.id) || []).length > 0) : groups
  const reqGroup = query.get('group') || ''
  const activeGroup = visibleGroups.find(g => g.id === reqGroup) || visibleGroups[0] || null
  const activeRules = activeGroup ? (matchedByGroup.get(activeGroup.id) || []) : []
  const activeAllRules = activeGroup ? (allByGroup.get(activeGroup.id) || []) : []

  return html`<section class="page wide rules-page">
    <div class="rules-layout">
      <aside class="rules-sidebar" aria-label="Навигация по правилам">
        <input type="search" placeholder="Поиск правил…" aria-label="Поиск правил" value=${search}
          onInput=${e => setQuery(query, { q: e.currentTarget.value, view: '', tab: '' })}/>
        <div class="sidebar-label">Группы</div>
        ${!visibleGroups.length
          ? html`<p class="muted small" style="padding: 0 .45rem">Ничего не найдено</p>`
          : html`<ul class="sidebar-list">${visibleGroups.map(g => {
              const st = groupState(g)
              const shown = filtering ? (matchedByGroup.get(g.id) || []) : null
              const activeCount = shown ? shown.filter(r => r.effective_action !== 'disabled').length : ((g.counts?.enforce || 0) + (g.counts?.observe || 0))
              const totalCount = shown ? shown.length : (g.counts?.total || (allByGroup.get(g.id) || []).length)
              return html`<li key=${g.id}>
                <a class="sidebar-item" href=${href(['rules'], { group: g.id, q: search || undefined, custom: customOnly ? '1' : undefined })}
                  aria-current=${!view && activeGroup?.id === g.id ? 'page' : null}>
                  <span class=${'dot act-' + (st.action || 'mixed')}></span>
                  <span class="name" title=${g.title || g.id}>${g.title || g.id}</span>
                  <span class="ratio">${formatCount(activeCount)}/${formatCount(totalCount)}</span>
                </a>
              </li>`
            })}</ul>`}
        <div class="sidebar-divider"></div>
        <div class="sidebar-label">Дополнительно</div>
        <ul class="sidebar-list">
          <li><a class="sidebar-item" href=${href(['rules'], { view: 'exceptions' })} aria-current=${view === 'exceptions' ? 'page' : null}>
            <span class="name">Исключения${exceptions.data ? ` (${formatCount(excItems.length)})` : ''}</span>
          </a></li>
          <li><a class="sidebar-item" href=${href(['rules'], { view: 'rulesets' })} aria-current=${view === 'rulesets' ? 'page' : null}>
            <span class="name">Наборы правил${rulesets.data ? ` (${formatCount(rsItems.length)})` : ''}</span>
            ${updates > 0 && html`<span class="update-dot" title=${`Доступно обновлений: ${updates}`}></span>`}
          </a></li>
          <li><a class="sidebar-item" href=${href(['rules'], { view: 'health' })} aria-current=${view === 'health' ? 'page' : null}>
            <span class="name">Диагностика</span>
          </a></li>
        </ul>
        ${can('builder.save') && html`<a class="btn primary sidebar-cta" href=${href(['rules', 'builder'])}>+ Своё правило</a>`}
      </aside>
      <div class="rules-main">
        ${view === 'exceptions' ? html`<${Exceptions} embedded onChanged=${refreshAll}/>`
          : view === 'rulesets' ? html`<${RuleSets} embedded onChanged=${refreshAll}/>`
          : view === 'health' ? html`<${HealthTab} embedded/>`
          : !activeGroup ? html`<${Notice}>Под фильтр ничего не попало.<//>`
          : html`
            <header class="page-head" style="margin-bottom: 0">
              <div>
                <h1>${activeGroup.title || activeGroup.id}</h1>
                ${activeGroup.description && html`<p class="muted">${activeGroup.description}</p>`}
              </div>
              ${activeGroup.category && html`<span class=${'pill cat-' + activeGroup.category.toLowerCase()}>${categoryLabels[activeGroup.category] || activeGroup.category}</span>`}
            </header>
            <${GroupStrip} group=${activeGroup} rules=${activeAllRules} control=${control} busy=${m.busy}
              onGroupAction=${onGroupAction} onGroupMask=${onGroupMask}/>
            <${ErrorNotice} error=${m.error}/>
            ${!activeRules.length ? html`<${Notice}>В этой группе нет подходящих правил.<//>` : html`
              <div class="r-table" role="table" aria-label=${'Правила группы ' + (activeGroup.title || activeGroup.id)}>
                <div class="r-head" role="row">
                  <div role="columnheader">Правило</div>
                  <div role="columnheader">24ч</div>
                  <div role="columnheader">Действие</div>
                  <div role="columnheader">Чем заменять</div>
                  <div role="columnheader"></div>
                </div>
                ${activeRules.map(r => html`<${RuleRow} key=${r.id} r=${r} group=${activeGroup} control=${control} busy=${m.busy}
                  openMenu=${openMenu} setOpenMenu=${setOpenMenu} onAction=${onRuleAction} onMask=${onRuleMask}/>`)}
              </div>`}`}
      </div>
    </div>
  </section>`
}

export function RuleHits({ rule, query, selected }) {
  const size = 50
  const list = useCursorList('journal.hits', { rule, limit: size })
  return html`
    <div class="toolbar"><h2 class="toolbar-title">Срабатывания правила <code>${rule}</code></h2>
      ${scopes().includes('reveal') && html`<label class="check" title="Показывать исходные значения и переписку (если сохранены в журнале)">
        <input type="checkbox" checked=${reveal} onChange=${e => setReveal(e.currentTarget.checked)}/><span>Раскрыть значения</span></label>`}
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
