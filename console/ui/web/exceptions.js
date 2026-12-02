// Structured exceptions: values or patterns that are never masked, scoped by
// entity types, rules, endpoints and JSON paths. Policy exceptions are edited
// in place; rule-set exceptions are read-only and come with their source.
import { useState } from './vendor/preact-htm.js'
import { html, href, useApi, useMutation, can, Chips, Field, Modal, Toggle, ReasonField, ErrorNotice, Notice, Loading, opts } from './lib.js'

const blank = () => ({ id: '', value: '', pattern: '', types: [], rules: [], endpoints: [], paths: [], note: '', enabled: true })

// useSuggestions loads the autocomplete registries once per form.
function useSuggestions() {
  const meta = useApi(can('builder.meta') ? 'builder.meta' : null)
  const catalog = useApi('rules.catalog')
  return {
    types: opts(meta.data?.entity_types),
    endpoints: opts(meta.data?.endpoints),
    rules: (catalog.data?.rules || []).map(r => ({ id: r.id, label: r.title || r.id })),
  }
}

function ExceptionForm({ initial, onSaved, onCancel, compact }) {
  const [x, setX] = useState(() => ({ ...blank(), ...initial }))
  const [reason, setReason] = useState('')
  const [usePattern, setUsePattern] = useState(!!initial?.pattern && !initial?.value)
  const s = useSuggestions()
  const m = useMutation()
  const set = (k, v) => setX(p => ({ ...p, [k]: v }))
  const valid = usePattern ? !!x.pattern.trim() : !!x.value.trim()
  const save = async e => {
    e.preventDefault()
    const exception = { ...x, value: usePattern ? '' : x.value, pattern: usePattern ? x.pattern : '' }
    try { await m.run('exceptions.save', { exception, reason }); onSaved(exception) } catch { /* shown */ }
  }
  return html`<form class="form-grid exception-form" onSubmit=${save}>
    <div class="field wide"><span class="field-label">Что исключить</span>
      <div class="row-actions">
        <button type="button" class=${'btn small' + (!usePattern ? ' pressed' : '')} aria-pressed=${!usePattern} onClick=${() => setUsePattern(false)}>Точное значение</button>
        <button type="button" class=${'btn small' + (usePattern ? ' pressed' : '')} aria-pressed=${usePattern} onClick=${() => setUsePattern(true)}>Шаблон (RE2)</button>
      </div>
      ${usePattern
        ? html`<input class="mono" type="text" value=${x.pattern} placeholder="^test-.*@example\\.com$" onInput=${e => set('pattern', e.currentTarget.value)}/>`
        : html`<input class="mono" type="text" value=${x.value} placeholder="Значение, которое не нужно маскировать" onInput=${e => set('value', e.currentTarget.value)}/>`}
    </div>
    <${Field} label="Типы сущностей" hint="Пусто — любые"><${Chips} value=${x.types} onChange=${v => set('types', v)} suggestions=${s.types} mono/><//>
    <${Field} label="Правила" hint="Пусто — все правила"><${Chips} value=${x.rules} onChange=${v => set('rules', v)} suggestions=${s.rules} mono/><//>
    ${!compact && html`<${Field} label="Эндпоинты" hint="Пусто — все"><${Chips} value=${x.endpoints} onChange=${v => set('endpoints', v)} suggestions=${s.endpoints} mono/><//>`}
    <${Field} label="JSON-пути" hint="Например $.messages[*].content"><${Chips} value=${x.paths} onChange=${v => set('paths', v)} mono/><//>
    <${Field} label="Заметка" wide><input type="text" value=${x.note} placeholder="Зачем это исключение" onInput=${e => set('note', e.currentTarget.value)}/><//>
    <label class="check"><input type="checkbox" checked=${x.enabled} onChange=${e => set('enabled', e.currentTarget.checked)}/> Включено</label>
    <div class="wide"><${ReasonField} value=${reason} onChange=${setReason}/></div>
    <div class="wide"><${ErrorNotice} error=${m.error}/></div>
    <div class="row-actions wide">
      <button type="submit" class="btn primary" disabled=${m.busy || !valid}>${x.id ? 'Сохранить' : 'Добавить исключение'}</button>
      <button type="button" class="btn" onClick=${onCancel}>Отмена</button>
    </div>
  </form>`
}

// QuickException is the one-click "add to exceptions" from a flow finding.
export function QuickException({ hit, flow, onClose }) {
  const [done, setDone] = useState(false)
  const initial = { value: hit.original || '', rules: hit.rule_id ? [hit.rule_id] : [], types: hit.type ? [hit.type] : [], paths: hit.path ? [hit.path] : [], endpoints: flow?.endpoint ? [flow.endpoint] : [], note: `Из обмена ${(flow?.id || '').slice(0, 8)}` }
  return html`<${Modal} title="Добавить в исключения" onClose=${onClose}>
    ${done ? html`<${Notice} tone="ok">Исключение сохранено. <a href=${href(['exceptions'])}>Открыть исключения</a><//>
        <div class="row-actions"><button type="button" class="btn" onClick=${onClose}>Закрыть</button></div>`
      : html`${!hit.original && html`<${Notice} tone="warn">Исходное значение скрыто. Включите «Раскрыть значения» или задайте шаблон вручную.<//>`}
        <${ExceptionForm} initial=${initial} compact onSaved=${() => setDone(true)} onCancel=${onClose}/>`}
  <//>`
}

function Row({ item, editing, onEdit, onDone, control }) {
  const e = item.exception
  const m = useMutation()
  const [confirm, setConfirm] = useState(false)
  const toggle = async enabled => { try { await m.run('exceptions.save', { exception: { ...e, enabled } }); onDone() } catch { /* shown */ } }
  const remove = async () => { try { await m.run('exceptions.delete', { id: e.id }, { id: e.id }); onDone() } catch { /* shown */ } }
  if (editing) return html`<tr class="editing"><td colspan="6"><${ExceptionForm} initial=${e} onSaved=${onDone} onCancel=${() => onEdit(null)}/></td></tr>`
  const scope = [['Типы', e.types], ['Правила', e.rules], ['Эндпоинты', e.endpoints], ['Пути', e.paths]].filter(([, v]) => v?.length)
  const editable = control && item.editable
  return html`<tr class=${e.enabled ? '' : 'idle'}>
    <td>${editable ? html`<${Toggle} checked=${e.enabled} disabled=${m.busy} label="Включено" onChange=${toggle}/>` : html`<span class=${'badge ' + (e.enabled ? 'ok' : 'muted')}>${e.enabled ? 'Вкл' : 'Выкл'}</span>`}</td>
    <td>${e.pattern ? html`<span class="badge info">RE2</span> <code>${e.pattern}</code>` : html`<code>${e.value}</code>`}${e.note && html`<span class="muted small block">${e.note}</span>`}</td>
    <td>${scope.length ? scope.map(([k, v]) => html`<span class="small block"><span class="muted">${k}:</span> ${v.map(x => html`<span class="tag mono">${x}</span>`)}</span>`) : html`<span class="muted small">Везде</span>`}</td>
    <td>${item.source === 'ruleset' ? html`<span class="badge accent" title="Из подписки на набор правил">Набор ${item.ruleset_id}</span>` : html`<span class="badge">Политика</span>`}</td>
    <td class="mono small muted">${e.id}</td>
    <td class="row-actions">${editable && html`
      <button type="button" class="btn small" onClick=${() => onEdit(e.id)}>Изменить</button>
      ${confirm ? html`<button type="button" class="btn small danger" disabled=${m.busy} onClick=${remove}>Удалить?</button><button type="button" class="btn small" onClick=${() => setConfirm(false)}>Нет</button>`
        : html`<button type="button" class="btn small" onClick=${() => setConfirm(true)}>Удалить</button>`}`}
      ${m.error && html`<span class="small danger-text">${m.error.message}</span>`}</td>
  </tr>`
}

export function Exceptions() {
  const [tick, setTick] = useState(0)
  const [editing, setEditing] = useState(null)
  const [search, setSearch] = useState('')
  const [source, setSource] = useState('')
  const result = useApi('exceptions.list', {}, tick)
  const control = can('exceptions.save')
  const done = () => { setEditing(null); setTick(t => t + 1) }
  const q = search.trim().toLowerCase()
  const items = (result.data?.items || []).filter(i => (!source || i.source === source) &&
    (!q || JSON.stringify(i.exception).toLowerCase().includes(q)))
  return html`<section class="page wide">
    <header class="page-head"><div><h1>Исключения</h1>
      <p class="muted">Значения и шаблоны, которые никогда не маскируются. Работают поверх всех правил и режимов.</p></div>
      <span class="spacer"></span>
      ${control && editing !== 'new' && html`<button type="button" class="btn primary" onClick=${() => setEditing('new')}>+ Добавить исключение</button>`}
    </header>
    ${editing === 'new' && html`<div class="panel"><h2>Новое исключение</h2><${ExceptionForm} onSaved=${done} onCancel=${() => setEditing(null)}/></div>`}
    <div class="toolbar flat" role="search">
      <input type="search" placeholder="Поиск по значению, правилу, пути…" value=${search} onInput=${e => setSearch(e.currentTarget.value)}/>
      <select value=${source} onChange=${e => setSource(e.currentTarget.value)}>
        <option value="">Все источники</option><option value="policy">Политика</option><option value="ruleset">Наборы правил</option>
      </select>
    </div>
    ${result.error ? html`<${ErrorNotice} error=${result.problem || result.error}/>` : !result.data ? html`<${Loading}/>` : !items.length ? html`<${Notice}>${q || source ? 'Под фильтр ничего не попало.' : 'Исключений нет.'}<//>` : html`
      <div class="table-scroll"><table class="grid compact static">
        <thead><tr><th></th><th>Значение</th><th>Область</th><th>Источник</th><th>ID</th><th></th></tr></thead>
        <tbody>${items.map(i => html`<${Row} key=${i.exception.id} item=${i} control=${control} editing=${editing === i.exception.id} onEdit=${setEditing} onDone=${done}/>`)}</tbody>
      </table></div>`}
  </section>`
}
