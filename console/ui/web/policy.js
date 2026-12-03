// #/policy — profiles, scoped route policies, host security and revision
// history with diff, rollback and backup. Everything edits the PolicyStore
// through Portal API v2 with compare-and-set on the policy revision.
import { useState } from './vendor/preact-htm.js'
import { html, href, apiGet, useApi, useMutation, can, Chips, Field, Modal, Toggle, TriSwitch, Segmented, ReasonField, ErrorNotice, Notice, Loading, Kpi,
  formatStamp, formatCount, formatLeft, useNow, modeLabel, modeTone, actionLabels, maskLabels, ttlOptions, download, slug } from './lib.js'

const sections = [['profiles', 'Профили'], ['routes', 'Маршрутные режимы'], ['security', 'Безопасность хоста'], ['revisions', 'Ревизии и бэкап']]
const operations = ['generate', 'complete', 'embed', 'count_tokens']

// --- Group actions (shared by profiles and routes) ---------------------------------

function GroupActions({ value = {}, onChange, groups }) {
  const entries = Object.entries(value)
  const [pick, setPick] = useState('')
  const free = [{ id: '*', title: 'Все группы (*)' }, ...groups].filter(g => !(g.id in value))
  return html`<div class="group-actions">
    ${!entries.length && html`<p class="muted small">Нет переопределений: группы работают по умолчанию.</p>`}
    ${entries.map(([g, a]) => html`<div class="ga-row" key=${g}>
      <span class="mono">${g === '*' ? '* (все)' : g}</span>
      <${TriSwitch} value=${a} onChange=${v => onChange({ ...value, [g]: v })}/>
      <button type="button" class="icon" aria-label="Убрать" onClick=${() => { const n = { ...value }; delete n[g]; onChange(n) }}>×</button>
    </div>`)}
    <div class="ga-row add">
      <select value=${pick} onChange=${e => setPick(e.currentTarget.value)}>
        <option value="">Группа…</option>${free.map(g => html`<option value=${g.id}>${g.title || g.id}</option>`)}
      </select>
      <button type="button" class="btn small" disabled=${!pick} onClick=${() => { onChange({ ...value, [pick]: 'enforce' }); setPick('') }}>+ Переопределить</button>
    </div>
  </div>`
}

const modeOptions = [['', 'Наследовать'], ['mask', 'Mask'], ['redact', 'Redact'], ['observe', 'Observe']]
const maskOptions = [['', 'Как в правилах'], ['token', maskLabels.token], ['alias', maskLabels.alias], ['redact', maskLabels.redact]]

// AllMasks edits the '*' entry of group_masks: how every group masks.
function AllMasks({ value = {}, onChange, labelId }) {
  const set = v => { const n = { ...value }; if (v) n['*'] = v; else delete n['*']; onChange(Object.keys(n).length ? n : undefined) }
  return html`<${Segmented} value=${value['*'] || ''} onChange=${set} options=${maskOptions} labelledBy=${labelId} small/>`
}

// The gateway mode applies to every rule at once: Mask lets each rule mask
// as its own mode says; Redact and Observe are emergency switches.
const gatewayModes = [
  ['mask', 'Mask', 'mask', 'Каждое правило маскирует по своему режиму (Token, Alias или Redact)'],
  ['redact', 'Redact', 'redact', 'Все правила вымарывают значения без восстановления'],
  ['observe', 'Observe', 'observe', 'Только журнал, трафик не меняется'],
]

function GatewayMode({ data, reload }) {
  const g = data.policy.global_mode || {}
  const [open, setOpen] = useState(false)
  const [mode, setMode] = useState(g.mode || 'mask')
  const [ttl, setTTL] = useState(0)
  const [reason, setReason] = useState('')
  const now = useNow(1000, !!g.expires_at)
  const m = useMutation()
  const apply = async e => {
    e.preventDefault()
    try { await m.run('policy.mode_set', { mode, ttl_seconds: ttl || undefined, reason }); setOpen(false); reload() } catch { /* shown */ }
  }
  return html`<div class="kpi gateway-mode"><dt>Режим шлюза</dt>
    <dd><span class=${'mode-tag tone-' + modeTone(g.mode)}>${modeLabel(g.mode)}</span>
      ${can('policy.mode_set') && html` <button type="button" class="btn small" aria-expanded=${open} onClick=${() => setOpen(!open)}>Сменить</button>`}</dd>
    <small class="muted">${g.expires_at ? `ещё ${formatLeft(g.expires_at, now)}, затем ${modeLabel(g.restore_mode)}` : 'постоянно'}</small>
    ${open && html`<form class="mode-switcher" onSubmit=${apply} aria-label="Смена режима шлюза">
      <${Segmented} label="Режим шлюза" value=${mode} onChange=${setMode} options=${gatewayModes}/>
      <p class="muted small">${gatewayModes.find(x => x[0] === mode)?.[3]}</p>
      <label class="field"><span class="field-label">Срок действия</span>
        <select value=${ttl} onChange=${e => setTTL(Number(e.currentTarget.value))}>${ttlOptions.map(([v, l]) => html`<option value=${v}>${l}</option>`)}</select></label>
      <${ReasonField} value=${reason} onChange=${setReason}/>
      <${ErrorNotice} error=${m.error}/>
      <div class="row-actions"><button type="submit" class="btn primary" disabled=${m.busy}>Применить</button>
        <button type="button" class="btn" onClick=${() => setOpen(false)}>Отмена</button></div>
    </form>`}
  </div>`
}

// --- A. Profiles ----------------------------------------------------------------

function ProfileEditor({ initial, groups, onClose, onSaved }) {
  const [p, setP] = useState(() => ({ id: '', name: '', description: '', mode: 'mask', group_actions: { '*': 'enforce' }, ...initial, built_in: false }))
  const [reason, setReason] = useState('')
  const m = useMutation()
  const creating = !initial?.id
  const set = (k, v) => setP(x => ({ ...x, [k]: v }))
  const save = async e => {
    e.preventDefault()
    const profile = { ...p, id: p.id || slug(p.name) }
    if (!profile.mode) delete profile.mode
    if (!profile.group_masks) delete profile.group_masks
    try { await m.run('policy.profile_save', { profile, reason }); onSaved() } catch { /* shown */ }
  }
  return html`<${Modal} title=${creating ? 'Новый профиль' : 'Профиль ' + p.name} onClose=${onClose} wide>
    <form class="form-grid" onSubmit=${save}>
      <${Field} label="Название"><input type="text" value=${p.name} required onInput=${e => set('name', e.currentTarget.value)}/><//>
      <${Field} label="ID" hint=${creating ? 'Строчные буквы, цифры, - и _' : 'Не меняется'}>
        <input class="mono" type="text" value=${p.id || slug(p.name)} disabled=${!creating} onInput=${e => set('id', e.currentTarget.value)}/><//>
      <${Field} label="Описание" wide><input type="text" value=${p.description || ''} onInput=${e => set('description', e.currentTarget.value)}/><//>
      <${Field} label="Режим" group labelId="profile-mode"><${Segmented} value=${p.mode || ''} onChange=${v => set('mode', v)} options=${modeOptions} labelledBy="profile-mode" small/><//>
      <${Field} label="Маскирование всех групп" group labelId="profile-masks" hint="Alias достаётся только правилам с источником псевдонима">
        <${AllMasks} value=${p.group_masks || {}} onChange=${v => set('group_masks', v)} labelId="profile-masks"/><//>
      <div class="field wide"><span class="field-label">Действия групп правил</span>
        <${GroupActions} value=${p.group_actions || {}} groups=${groups} onChange=${v => set('group_actions', v)}/></div>
      <div class="wide"><${ReasonField} value=${reason} onChange=${setReason}/></div>
      <div class="wide"><${ErrorNotice} error=${m.error}/></div>
      <div class="row-actions wide"><button class="btn primary" type="submit" disabled=${m.busy || !p.name.trim()}>Сохранить профиль</button>
        <button class="btn" type="button" onClick=${onClose}>Отмена</button></div>
    </form>
  <//>`
}

function Profiles({ data, groups, reload }) {
  const pol = data.policy
  const [editing, setEditing] = useState(null)
  const [confirmDelete, setConfirmDelete] = useState('')
  const [reason, setReason] = useState('')
  const m = useMutation()
  const control = can('policy.profile_activate')
  const activate = async id => { try { await m.run('policy.profile_activate', { profile_id: id, reason }); setReason(''); reload() } catch { /* shown */ } }
  const remove = async id => { try { await m.run('policy.profile_delete', { id, reason }, { id }); setConfirmDelete(''); reload() } catch { /* shown */ } }
  return html`<section>
    <div class="section-head"><p class="muted">Профиль задаёт режим, действия и режимы маскирования групп правил одним переключением.</p>
      <span class="spacer"></span>
      ${can('policy.profile_save') && html`<button class="btn primary" type="button" onClick=${() => setEditing({})}>+ Создать профиль</button>`}</div>
    <${ErrorNotice} error=${m.error}/>
    <div class="profile-grid">${(pol.profiles || []).map(p => {
      const active = p.id === pol.active_profile_id
      const actions = Object.entries(p.group_actions || {})
      return html`<article class=${'profile-card' + (active ? ' active' : '')} key=${p.id}>
        <header><h3>${active && html`<span class="check" aria-label="Активен">✓</span>`}${p.name}</h3>
          ${p.built_in ? html`<span class="badge">Встроенный</span>` : html`<span class="badge accent">Свой</span>`}</header>
        <p class="muted small">${p.description || '—'}</p>
        <div class="profile-meta">
          ${p.mode && html`<span class=${'mode-tag tone-' + modeTone(p.mode)}>${modeLabel(p.mode)}</span>`}
          ${p.group_masks?.['*'] && html`<span class="tag" title="Режим маскирования всех групп">маскирование: ${maskLabels[p.group_masks['*']]}</span>`}
          ${p.security && html`<span class="badge warn" title="Профиль меняет политику безопасности хоста">Безопасность</span>`}
          ${actions.slice(0, 4).map(([g, a]) => html`<span class=${'tag act-' + a}>${g === '*' ? 'все' : g}: ${actionLabels[a]}</span>`)}
          ${actions.length > 4 && html`<span class="muted small">+${actions.length - 4}</span>`}
        </div>
        <footer class="row-actions">
          ${active ? html`<span class="badge ok">Активен</span>` : control && html`<button class="btn small primary" type="button" disabled=${m.busy} onClick=${() => activate(p.id)}>Активировать</button>`}
          ${!p.built_in && can('policy.profile_save') && html`<button class="btn small" type="button" onClick=${() => setEditing(p)}>Изменить</button>`}
          ${p.built_in && can('policy.profile_save') && html`<button class="btn small" type="button" title="Создать свой профиль на основе этого" onClick=${() => setEditing({ ...p, id: '', name: p.name + ' (копия)', built_in: false })}>Дублировать</button>`}
          ${!p.built_in && !active && can('policy.profile_delete') && (confirmDelete === p.id
            ? html`<button class="btn small danger" type="button" disabled=${m.busy} onClick=${() => remove(p.id)}>Удалить?</button>`
            : html`<button class="btn small" type="button" onClick=${() => setConfirmDelete(p.id)}>Удалить</button>`)}
        </footer>
      </article>`
    })}</div>
    ${control && html`<div class="narrow"><${ReasonField} value=${reason} onChange=${setReason} label="Причина активации / удаления"/></div>`}
    ${editing && html`<${ProfileEditor} initial=${editing.id || editing.name ? editing : null} groups=${groups} onClose=${() => setEditing(null)} onSaved=${() => { setEditing(null); reload() }}/>`}
  </section>`
}

// --- B. Route policies ------------------------------------------------------------

function matchSummary(match = {}) {
  const parts = [['Эндпоинты', match.endpoints], ['Хосты', match.hosts], ['Провайдеры', match.providers], ['Модели', match.models], ['Операции', match.operations], ['Вызывающие', match.callers]]
    .filter(([, v]) => v?.length)
  return parts.length ? parts : [['Все запросы', []]]
}

function RouteEditor({ initial, data, groups, onClose, onSave }) {
  const caps = data.host_capabilities || {}
  const [r, setR] = useState(() => ({ id: '', name: '', enabled: true, priority: 0, match: {}, mode: '', profile_id: '', group_actions: {}, ...initial }))
  const set = (k, v) => setR(x => ({ ...x, [k]: v }))
  const setMatch = (k, v) => setR(x => ({ ...x, match: { ...x.match, [k]: v } }))
  const endpoints = (data.endpoints || []).map(e => ({ id: e.id, label: e.label || e.provider || e.id }))
  const matchers = [
    ['endpoints', 'Эндпоинты', true, endpoints],
    ['hosts', 'Хосты', caps.supports_host_routes],
    ['providers', 'Провайдеры', caps.supports_provider_routes, [...new Set((data.endpoints || []).map(e => e.provider).filter(Boolean))]],
    ['models', 'Модели', caps.supports_model_routes],
    ['callers', 'Вызывающие', caps.supports_caller_routes],
  ]
  return html`<${Modal} title=${initial?.id ? 'Маршрут ' + (r.name || r.id) : 'Новый маршрут'} onClose=${onClose} wide>
    <form class="form-grid" onSubmit=${e => { e.preventDefault(); onSave({ ...r, id: r.id || slug(r.name) || 'route_' + Date.now().toString(36) }) }}>
      <${Field} label="Название"><input type="text" value=${r.name} required onInput=${e => set('name', e.currentTarget.value)}/><//>
      <${Field} label="ID"><input class="mono" type="text" value=${r.id || slug(r.name)} disabled=${!!initial?.id} onInput=${e => set('id', e.currentTarget.value)}/><//>
      <h3 class="wide">Условия (все заданные должны совпасть)</h3>
      ${matchers.filter(([, , on]) => on).map(([k, label, , sugg]) => html`<${Field} label=${label} hint="Пусто — любые">
        <${Chips} value=${r.match[k] || []} onChange=${v => setMatch(k, v)} suggestions=${sugg} mono/><//>`)}
      <div class="field"><span class="field-label">Операции</span><div class="check-row">
        ${operations.map(o => html`<label class="check"><input type="checkbox" checked=${(r.match.operations || []).includes(o)}
          onChange=${e => setMatch('operations', e.currentTarget.checked ? [...(r.match.operations || []), o] : (r.match.operations || []).filter(x => x !== o))}/> <code>${o}</code></label>`)}
      </div></div>
      <h3 class="wide">Действие</h3>
      <${Field} label="Режим" group labelId="route-mode"><${Segmented} value=${r.mode || ''} onChange=${v => set('mode', v)} options=${modeOptions} labelledBy="route-mode" small/><//>
      <${Field} label="Маскирование всех групп" group labelId="route-masks"><${AllMasks} value=${r.group_masks || {}} onChange=${v => set('group_masks', v)} labelId="route-masks"/><//>
      <${Field} label="Профиль" hint="Применить действия групп профиля">
        <select value=${r.profile_id || ''} onChange=${e => set('profile_id', e.currentTarget.value)}>
          <option value="">— не менять —</option>${(data.policy.profiles || []).map(p => html`<option value=${p.id}>${p.name}</option>`)}
        </select><//>
      <div class="field wide"><span class="field-label">Переопределения групп</span>
        <${GroupActions} value=${r.group_actions || {}} groups=${groups} onChange=${v => set('group_actions', v)}/></div>
      <div class="row-actions wide"><button class="btn primary" type="submit" disabled=${!r.name.trim()}>Готово</button>
        <button class="btn" type="button" onClick=${onClose}>Отмена</button>
        <span class="muted small">Изменения применятся после «Сохранить маршруты».</span></div>
    </form>
  <//>`
}

function Routes({ data, groups, reload }) {
  const initial = [...(data.policy.routes || [])].sort((a, b) => b.priority - a.priority)
  const [draft, setDraft] = useState(initial)
  const [editing, setEditing] = useState(null)
  const [reason, setReason] = useState('')
  const m = useMutation()
  const control = can('policy.routes_set')
  const dirty = JSON.stringify(draft) !== JSON.stringify(initial)
  const move = (i, d) => { const n = [...draft]; const [x] = n.splice(i, 1); n.splice(i + d, 0, x); setDraft(n) }
  const save = async () => {
    const routes = draft.map((r, i) => ({ ...r, priority: (draft.length - i) * 10 }))
    try { await m.run('policy.routes_set', { routes, reason }); setReason(''); reload() } catch { /* shown */ }
  }
  const upsert = r => { const i = draft.findIndex(x => x.id === r.id); setDraft(i < 0 ? [r, ...draft] : draft.map(x => x.id === r.id ? r : x)); setEditing(null) }
  return html`<section>
    <div class="section-head"><p class="muted">Маршруты меняют режим для части трафика. Сверху — выше приоритет; срабатывает первый подходящий.
      Хост: <code>${data.host_kind || '—'}</code>.</p><span class="spacer"></span>
      ${control && html`<button class="btn" type="button" onClick=${() => setEditing({})}>+ Добавить маршрут</button>`}</div>
    ${!draft.length ? html`<${Notice}>Маршрутов нет: весь трафик идёт в глобальном режиме.<//>` : html`
    <ol class="route-list">${draft.map((r, i) => html`<li class=${'route-row' + (r.enabled ? '' : ' idle')} key=${r.id}>
      <div class="order">${control && html`<button type="button" class="icon" disabled=${i === 0} aria-label="Выше" onClick=${() => move(i, -1)}>▲</button>
        <button type="button" class="icon" disabled=${i === draft.length - 1} aria-label="Ниже" onClick=${() => move(i, 1)}>▼</button>`}</div>
      <${Toggle} checked=${r.enabled} disabled=${!control} label="Включён" onChange=${v => setDraft(draft.map(x => x.id === r.id ? { ...x, enabled: v } : x))}/>
      <div class="route-main"><strong>${r.name || r.id}</strong> <span class="muted mono small">${r.id}</span>
        <div class="small">${matchSummary(r.match).map(([k, v]) => html`<span class="match"><span class="muted">${k}${v.length ? ':' : ''}</span> ${v.map(x => html`<span class="tag mono">${x}</span>`)}</span>`)}</div></div>
      <div class="route-action">
        ${r.mode ? html`<span class=${'mode-tag tone-' + modeTone(r.mode)}>${modeLabel(r.mode)}</span>` : html`<span class="muted small">режим наследуется</span>`}
        ${r.group_masks?.['*'] && html`<span class="tag">маскирование: ${maskLabels[r.group_masks['*']]}</span>`}
        ${r.profile_id && html`<span class="tag">профиль ${r.profile_id}</span>`}
        ${Object.keys(r.group_actions || {}).length > 0 && html`<span class="tag">${Object.keys(r.group_actions).length} групп</span>`}
      </div>
      ${control && html`<div class="row-actions"><button type="button" class="btn small" onClick=${() => setEditing(r)}>Изменить</button>
        <button type="button" class="btn small" onClick=${() => setDraft(draft.filter(x => x.id !== r.id))}>Удалить</button></div>`}
    </li>`)}</ol>`}
    ${control && dirty && html`<div class="savebar"><span><strong>Есть несохранённые изменения маршрутов.</strong></span>
      <${ReasonField} value=${reason} onChange=${setReason}/>
      <button class="btn primary" type="button" disabled=${m.busy} onClick=${save}>Сохранить маршруты</button>
      <button class="btn" type="button" onClick=${() => setDraft(initial)}>Сбросить</button></div>`}
    <${ErrorNotice} error=${m.error}/>
    ${editing && html`<${RouteEditor} initial=${editing.id ? editing : null} data=${data} groups=${groups} onClose=${() => setEditing(null)} onSave=${upsert}/>`}
  </section>`
}

// --- C. Host security -------------------------------------------------------------

function Security({ data, reload }) {
  const caps = data.host_capabilities || {}
  const sec = data.policy.security || {}
  const [reason, setReason] = useState('')
  const m = useMutation()
  const control = can('policy.security_set')
  const set = async (k, v) => { try { await m.run('policy.security_set', { security: { ...sec, [k]: v }, reason }); reload() } catch { /* shown */ } }
  const cards = [
    { k: 'provider_credentials', title: 'Учётные данные провайдера', text: 'Блокировать запросы, в теле которых найден ключ самого LLM-провайдера.', on: sec.provider_credentials === 'block', value: on => on ? 'block' : 'allow', state: sec.provider_credentials === 'block' ? 'block' : 'allow' },
    { k: 'observe_strict', title: 'Строгий Observe', text: 'В режиме наблюдения блокировать запрос, если сканирование не удалось выполнить.', on: !!sec.observe_strict, value: on => on },
    { k: 'audit_required', title: 'Обязательный аудит', text: 'Отклонять изменения политики без причины в заметке.', on: !!sec.audit_required, value: on => on },
    caps.supports_on_unsupported && { k: 'on_unsupported', title: 'Неподдерживаемые форматы', text: 'Что делать с запросами, тело которых не удаётся разобрать (mitmproxy).', on: sec.on_unsupported !== 'pass', value: on => on ? 'block' : 'pass', state: sec.on_unsupported || 'block' },
    caps.supports_file_operations && { k: 'file_operations', title: 'Файловые операции', text: 'Загрузка файлов провайдеру (Files API) не сканируется — блокировать её.', on: sec.file_operations !== 'allow', value: on => on ? 'block' : 'allow', state: sec.file_operations || 'block' },
  ].filter(Boolean)
  const telemetryOptions = [
    ['mask', 'Маскировать', 'mask', 'Маскировать строки в телеметрии как обычно'],
    ['drop', 'Гасить (200 OK)', '', 'Отвечать локально 200 OK / Grpc-Status 0, ничего не отправляя наружу'],
    ['block', 'Блокировать (422)', 'redact', 'Отклонять телеметрию с HTTP 422 / ошибкой gRPC'],
  ]
  const telemetryValue = sec.telemetry || 'mask'
  return html`<section>
    <p class="muted">Защитные политики хоста <code>${data.host_kind || '—'}</code>. Неподдерживаемые хостом настройки скрыты.</p>
    <div class="security-grid">${cards.map(c => html`<article class=${'security-card' + (c.on ? ' on' : '')} key=${c.k}>
      <header><h3>${c.title}</h3><${Toggle} checked=${c.on} disabled=${!control || m.busy} label=${c.title} onChange=${on => set(c.k, c.value(on))}/></header>
      <p class="muted small">${c.text}</p>
      ${c.state && html`<code class="small">${c.k}: ${c.state}</code>`}
    </article>`)}
    ${caps.supports_telemetry_policy && html`<article class=${'security-card' + (telemetryValue !== 'mask' ? ' on' : '')} key="telemetry">
      <header><h3>Телеметрия агентов</h3></header>
      <p class="muted small">Что делать с запросами на эндпоинты телеметрии (OTLP, аналитика, метрики агентов). Функциональные запросы не затрагиваются.</p>
      <${Segmented} small value=${telemetryValue} options=${telemetryOptions} disabled=${!control || m.busy} label="Телеметрия агентов" onChange=${v => set('telemetry', v)}/>
      <code class="small">telemetry: ${telemetryValue}</code>
    </article>`}</div>
    ${control && html`<div class="narrow"><${ReasonField} value=${reason} onChange=${setReason}/></div>`}
    <${ErrorNotice} error=${m.error}/>
  </section>`
}

// --- D. Revisions, rollback, backup ---------------------------------------------------

const sectionNames = { global_mode: 'Режим', security: 'Безопасность', active_profile: 'Активный профиль', profiles: 'Профили', routes: 'Маршруты', rulesets: 'Наборы правил', group_overrides: 'Группы', rule_overrides: 'Правила', group_masks: 'Маскирование групп', rule_masks: 'Маскирование правил', custom_rules: 'Свои правила', exceptions: 'Исключения' }
const kindNames = { mode: 'режим', security: 'безопасность', profile: 'профиль', routes: 'маршруты', rollback: 'откат', import: 'импорт', rules: 'правила', ruleset: 'набор правил', exception: 'исключения', custom_rule: 'своё правило', bootstrap: 'начальная' }
const show = v => v == null ? '—' : typeof v === 'object' ? JSON.stringify(v) : String(v)

function Diff({ diff }) {
  if (!diff.sections?.length) return html`<${Notice}>Ревизии совпадают.<//>`
  return html`<dl class="diff-list">${diff.sections.map(s => {
    const d = diff[s]
    if (!d) return html`<div><dt>${sectionNames[s] || s}</dt><dd>изменено</dd></div>`
    if ('from' in d || 'to' in d) return html`<div><dt>${sectionNames[s] || s}</dt><dd><code class="del">${show(d.from)}</code> → <code class="add">${show(d.to)}</code></dd></div>`
    return html`<div><dt>${sectionNames[s] || s}</dt><dd>
      ${(d.added || []).map(x => html`<span class="tag add">+ ${x}</span>`)}${(d.removed || []).map(x => html`<span class="tag del">− ${x}</span>`)}${(d.changed || []).map(x => html`<span class="tag chg">~ ${x}</span>`)}</dd></div>`
  })}</dl>`
}

function Revisions({ data, reload }) {
  const [offset, setOffset] = useState(0)
  const [tick, setTick] = useState(0)
  const [diff, setDiff] = useState(null)
  const [confirm, setConfirm] = useState(null)
  const [reason, setReason] = useState('')
  const [importing, setImporting] = useState(null)
  const [exportError, setExportError] = useState(null)
  const m = useMutation()
  const limit = 20
  const list = useApi('policy.revisions', { limit, offset }, tick + ':' + data.revision)
  const current = list.data?.current_revision ?? data.revision
  const compare = async rev => {
    setDiff({ rev, loading: true })
    try { setDiff({ rev, data: await apiGet('policy.revision_diff', { from: rev, to: current }) }) } catch (e) { setDiff({ rev, error: e }) }
  }
  const rollback = async rev => { try { await m.run('policy.rollback', { target_revision: rev, reason }); setConfirm(null); setReason(''); setTick(t => t + 1); reload() } catch { /* shown */ } }
  const exportPolicy = async () => {
    try {
      const x = await apiGet('policy.export')
      download(`llm-guard-policy-rev${x.revision}.${x.format === 'yaml' ? 'yaml' : 'json'}`, x.data, x.format === 'yaml' ? 'application/yaml' : 'application/json')
    setExportError(null) } catch (e) { setExportError(e) }
  }
  const pickFile = e => {
    const f = e.currentTarget.files?.[0]
    if (!f) return
    f.text().then(text => setImporting({ name: f.name, text }))
    e.currentTarget.value = ''
  }
  const doImport = async () => { try { await m.run('policy.import', { data: importing.text, reason: reason || 'Импорт ' + importing.name }); setImporting(null); setReason(''); setTick(t => t + 1); reload() } catch { /* shown */ } }
  const total = list.data?.total || 0
  return html`<section>
    <div class="section-head"><p class="muted">Каждое изменение политики — неизменяемая ревизия. Текущая: <strong>#${current}</strong>.</p><span class="spacer"></span>
      ${can('policy.export') && html`<button type="button" class="btn" onClick=${exportPolicy}>↓ Экспорт политики</button>`}
      ${can('policy.import') && html`<label class="btn">↑ Импорт политики<input type="file" accept=".json,.yaml,.yml,application/json" hidden onChange=${pickFile}/></label>`}
    </div>
    ${importing && html`<div class="panel warn"><h3>Импорт «${importing.name}»</h3>
      <p class="small">Файл (${formatCount(importing.text.length)} символов) заменит всю политику новой ревизией. Откатить можно из истории.</p>
      <${ReasonField} value=${reason} onChange=${setReason}/>
      <div class="row-actions"><button type="button" class="btn danger" disabled=${m.busy} onClick=${doImport}>Импортировать</button>
        <button type="button" class="btn" onClick=${() => setImporting(null)}>Отмена</button></div></div>`}
    <${ErrorNotice} error=${m.error || exportError}/>
    ${list.error ? html`<${ErrorNotice} error=${list.problem || list.error}/>` : !list.data ? html`<${Loading}/>` : html`
      <div class="table-scroll"><table class="grid compact static">
        <thead><tr><th>#</th><th>Когда</th><th>Кто</th><th>Что</th><th>Причина</th><th></th></tr></thead>
        <tbody>${list.data.items.map(r => html`<tr key=${r.rev} class=${r.rev === current ? 'selected' : ''}>
          <td class="mono">#${r.rev}${r.rev === current && html` <span class="badge ok">текущая</span>`}</td>
          <td>${formatStamp(r.created_at)}</td><td>${r.actor || '—'}</td>
          <td>${kindNames[r.kind] || r.kind}${r.source_rev ? html` <span class="muted small">из #${r.source_rev}</span>` : ''}</td>
          <td class="truncate" title=${r.reason}>${r.reason || html`<span class="muted">—</span>`}</td>
          <td class="row-actions">${r.rev !== current && html`
            <button type="button" class="btn small" onClick=${() => compare(r.rev)}>Сравнить с текущей</button>
            ${can('policy.rollback') && (confirm === r.rev
              ? html`<button type="button" class="btn small danger" disabled=${m.busy} onClick=${() => rollback(r.rev)}>Откатить к #${r.rev}?</button><button type="button" class="btn small" onClick=${() => setConfirm(null)}>Нет</button>`
              : html`<button type="button" class="btn small" onClick=${() => setConfirm(r.rev)}>Откатить к #${r.rev}</button>`)}`}</td>
        </tr>`)}</tbody>
      </table></div>
      ${confirm && html`<div class="narrow"><${ReasonField} value=${reason} onChange=${setReason} label="Причина отката"/></div>`}
      <div class="pager"><button type="button" class="btn small" disabled=${offset === 0} onClick=${() => setOffset(Math.max(0, offset - limit))}>← Новее</button>
        <span class="muted small">${formatCount(offset + 1)}–${formatCount(Math.min(offset + limit, total))} из ${formatCount(total)}</span>
        <button type="button" class="btn small" disabled=${offset + limit >= total} onClick=${() => setOffset(offset + limit)}>Старее →</button></div>`}
    ${diff && html`<${Modal} title=${`Ревизия #${diff.rev} → текущая #${current}`} onClose=${() => setDiff(null)}>
      ${diff.loading ? html`<${Loading}/>` : diff.error ? html`<${ErrorNotice} error=${diff.error}/>` : html`<${Diff} diff=${diff.data}/>`}
      ${can('policy.rollback') && !diff.loading && html`<div class="row-actions"><button type="button" class="btn" onClick=${() => { setConfirm(diff.rev); setDiff(null) }}>Откатить к #${diff.rev}…</button></div>`}
    <//>`}
  </section>`
}

// --- Page -------------------------------------------------------------------------

export function Policy({ query, onChanged }) {
  const [tick, setTick] = useState(0)
  const policy = useApi('policy.get', {}, tick)
  const catalog = useApi('rules.catalog', {}, tick)
  const section = sections.some(([k]) => k === query.get('section')) ? query.get('section') : 'profiles'
  const reload = () => { setTick(t => t + 1); onChanged?.() }
  const d = policy.data
  const groups = catalog.data?.groups || []
  return html`<section class="page wide policy-page">
    <header class="page-head"><div><h1>Политика и режимы</h1>
      ${d && html`<p class="muted">Ревизия <strong>#${d.revision}</strong> · ${formatStamp(d.created_at)}${d.actor ? ' · ' + d.actor : ''}${d.reason ? ' · «' + d.reason + '»' : ''}</p>`}</div></header>
    ${d && html`<dl class="kpis">
      <${GatewayMode} key=${d.revision} data=${d} reload=${reload}/>
      <${Kpi} label="Правил в каталоге" value=${formatCount(d.compiled_rule_count)} note=${`${formatCount(d.active_rule_count)} enforce · ${formatCount(d.observe_rule_count)} observe · ${formatCount(d.disabled_rule_count)} off`}/>
      <${Kpi} label="Маршрутов" value=${formatCount((d.policy.routes || []).filter(r => r.enabled).length)} note=${`из ${formatCount((d.policy.routes || []).length)}`}/>
      <${Kpi} label="Скомпилировано" value=${html`<code class="small">${(d.compiled_revision || '—').slice(0, 19)}</code>`} tone=${d.last_error ? 'danger' : ''} note=${d.last_error || ''}/>
    </dl>`}
    <nav class="tabs inner" aria-label="Разделы политики">${sections.map(([k, l]) => html`<a href=${href(['policy'], { section: k })} aria-current=${section === k ? 'page' : null}>${l}</a>`)}</nav>
    ${policy.error ? html`<${ErrorNotice} error=${policy.problem || policy.error}/>` : !d ? html`<${Loading}/>`
      : section === 'profiles' ? html`<${Profiles} data=${d} groups=${groups} reload=${reload}/>`
      : section === 'routes' ? html`<${Routes} key=${d.revision} data=${d} groups=${groups} reload=${reload}/>`
      : section === 'security' ? html`<${Security} data=${d} reload=${reload}/>`
      : html`<${Revisions} data=${d} reload=${reload}/>`}
  </section>`
}
