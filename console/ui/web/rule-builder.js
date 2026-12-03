// #/rules/builder — visual rule builder with a live split-screen playground
// and conflict inspector. Rules are composed from recipes; the server compiles
// them to RE2 and validates examples. There is no raw YAML anywhere.
import { useEffect, useRef, useState } from './vendor/preact-htm.js'
import { html, href, apiGet, apiMutate, useApi, useMutation, useDebounced, can, Chips, Field, Segmented, ReasonField, ErrorNotice, Notice, Loading,
  opts, uniqueOpts, slug, formatCount, actionTitles, categoryLabels, maskLabels, maskTitles } from './lib.js'
import { Highlighted, conflictText, conflictDetail } from './playground.js'

const recipes = [
  ['token_prefix', 'Префикс / Токен', 'sk-live-…, ghp_…: известный префикс и случайный хвост'],
  ['key_value', 'Ключ = Значение', 'password=…, api_key: …'],
  ['phrase_value', 'Фраза + Значение', '«номер договора 12345»'],
  ['json_field', 'JSON-поле', '{"client_secret": "…"}'],
  ['dictionary', 'Словарь / Список', 'Кодовые названия, имена проектов'],
  ['custom_regex', 'Свой Regex', 'Полный контроль: RE2 с именованными группами'],
]
const charsets = [['alnum', 'A-Z a-z 0-9'], ['hex', 'hex'], ['base64url', 'base64url'], ['base64', 'base64'], ['digits', 'цифры'], ['token', 'токен (до пробела/кавычки)'], ['custom', 'свой класс']]
const valuePresets = [['', 'Свой шаблон…'], ['[0-9]{4,20}', 'Число 4–20 цифр'], ['[A-Za-z0-9_\\-]{8,}', 'Токен 8+ символов'], ['[^\\s"\',;]{6,}', 'До пробела (6+)'],
  ['[A-Z0-9]{2,4}-[0-9]{3,10}', 'Код вида AB-12345'], ['[0-9]{2}\\.[0-9]{2}\\.[0-9]{4}', 'Дата ДД.ММ.ГГГГ']]
const defaults = {
  token_prefix: { prefixes: [], charset: 'alnum', min_len: 16, max_len: 0, case_sensitive: true },
  key_value: { keys: [], separators: [':', '='], value_charset: 'token', min_len: 8, max_len: 0, allow_quotes: true, case_insensitive: true },
  phrase_value: { phrases: [], value_pattern: '[0-9]{4,20}', case_insensitive: true },
  json_field: { field_keys: [], value_pattern: '[^\\s"\',;]{6,}', case_insensitive: false },
  dictionary: { terms: [], whole_word: true, case_insensitive: true },
  custom_regex: { pattern: '', flags: [], value_capture: '' },
}
const fallbackChecks = ['luhn', 'mixed_chars', 'not_fqcn', 'inn_person', 'inn_org', 'snils', 'iban', 'ogrn']

const blankRule = () => ({
  id: '', group: '', title: '', description: '', category: 'SECRETS', action: 'enforce', tier: 'contextual', priority: 0, tags: [], mask_mode: '',
  recipe: { kind: 'token_prefix', token_prefix: { ...defaults.token_prefix }, entity_type: '', boundary: '', min_length: 0, min_entropy: 0,
    keywords: [], negative_keywords: [], use_default_dampeners: true, context_dampeners: [], allowlist: [], banlist: [], stopwords: [], checks: [],
    scope: { endpoints: [], paths: [], exclude_paths: [] }, examples: { match: [], skip: [] } },
})

// normalize fills every optional list so the form can bind without guards.
function normalize(r) {
  const b = blankRule()
  const rec = { ...b.recipe, ...(r.recipe || {}) }
  rec.scope = { ...b.recipe.scope, ...(rec.scope || {}) }
  rec.examples = { match: [], skip: [], ...(rec.examples || {}) }
  for (const k of ['keywords', 'negative_keywords', 'context_dampeners', 'allowlist', 'banlist', 'stopwords', 'checks']) rec[k] = rec[k] || []
  if (!rec[rec.kind]) rec[rec.kind] = { ...defaults[rec.kind] }
  return { ...b, ...r, tags: r.tags || [], recipe: rec }
}

// wire strips empty optional values and every recipe body but the chosen one.
function wire(r) {
  const rec = { ...r.recipe }
  for (const [k] of recipes) if (k !== rec.kind) delete rec[k]
  const clean = o => Object.fromEntries(Object.entries(o).filter(([, v]) => !(v === '' || v == null || (Array.isArray(v) && !v.length))))
  const scope = clean(rec.scope || {})
  const examples = clean({ match: (rec.examples?.match || []).filter(x => x.trim()), skip: (rec.examples?.skip || []).filter(x => x.trim()) })
  const out = clean({ ...rec, scope: undefined, examples: undefined })
  for (const k of ['min_length', 'min_entropy']) if (!out[k]) delete out[k]
  if (!out.use_default_dampeners) delete out.use_default_dampeners
  if (Object.keys(scope).length) out.scope = scope
  if (Object.keys(examples).length) out.examples = examples
  out[rec.kind] = rec[rec.kind]
  const rule = clean({ ...r, recipe: undefined })
  if (!rule.priority) delete rule.priority
  return { ...rule, id: r.id || slug(r.title), category: r.category, action: r.action, recipe: out }
}

// --- Small form helpers -----------------------------------------------------------

function Card({ n, title, children, hint }) {
  return html`<section class="builder-card"><header><span class="step">${n}</span><h2>${title}</h2>${hint && html`<span class="muted small">${hint}</span>`}</header>${children}</section>`
}
const errs = (errors, ...prefixes) => (errors || []).filter(e => prefixes.some(p => e.field === p || e.field?.startsWith(p + '.') || e.field?.startsWith(p + '['))).map(e => e.message).join('; ')
const num = (v, f) => { const n = Number(v); return Number.isFinite(n) ? n : f }

function CaseCheck({ value, onChange, label = 'Без учёта регистра' }) {
  return html`<label class="check"><input type="checkbox" checked=${!!value} onChange=${e => onChange(e.currentTarget.checked)}/> ${label}</label>`
}

function ValuePattern({ value, onChange, error }) {
  const preset = valuePresets.some(([p]) => p && p === value) ? value : ''
  return html`<${Field} label="Шаблон значения" wide error=${error} hint="RE2 для самого значения; выберите готовый или задайте свой">
    <div class="inline-pair"><select value=${preset} onChange=${e => e.currentTarget.value && onChange(e.currentTarget.value)}>${valuePresets.map(([p, l]) => html`<option value=${p}>${l}</option>`)}</select>
      <input class="mono" type="text" value=${value} onInput=${e => onChange(e.currentTarget.value)}/></div><//>`
}

// RecipeBody renders the inputs of the chosen recipe kind.
function RecipeBody({ kind, body, set, errors, captures }) {
  const e = f => errs(errors, 'recipe.' + kind + '.' + f, 'recipe.' + f)
  if (kind === 'token_prefix') return html`<div class="form-grid">
    <${Field} label="Префиксы" wide error=${e('prefixes')} hint="Enter после каждого"><${Chips} value=${body.prefixes} onChange=${v => set('prefixes', v)} placeholder="sk-live-, sk-test-" mono/><//>
    <${Field} label="Алфавит хвоста"><select value=${body.charset} onChange=${x => set('charset', x.currentTarget.value)}>${charsets.map(([v, l]) => html`<option value=${v}>${l}</option>`)}</select><//>
    ${body.charset === 'custom' && html`<${Field} label="Свой класс" error=${e('custom_charset')}><input class="mono" type="text" value=${body.custom_charset || ''} placeholder="[A-Za-z0-9._~]" onInput=${x => set('custom_charset', x.currentTarget.value)}/><//>`}
    <${Field} label="Длина хвоста" error=${e('min_len') || e('max_len')} hint="макс. 0 — без ограничения"><div class="inline-pair">
      <input type="number" min="1" value=${body.min_len} onInput=${x => set('min_len', num(x.currentTarget.value, 0))}/> — <input type="number" min="0" value=${body.max_len || 0} onInput=${x => set('max_len', num(x.currentTarget.value, 0))}/></div><//>
    <${CaseCheck} value=${body.case_sensitive} onChange=${v => set('case_sensitive', v)} label="Учитывать регистр префикса"/>
  </div>`
  if (kind === 'key_value') return html`<div class="form-grid">
    <${Field} label="Имена ключей" wide error=${e('keys')}><${Chips} value=${body.keys} onChange=${v => set('keys', v)} placeholder="password, api_key, secret" mono/><//>
    <div class="field"><span class="field-label">Разделители</span><div class="check-row">${['=', ':', '=>', ' '].map(sep => html`<label class="check"><input type="checkbox" checked=${(body.separators || []).includes(sep)}
      onChange=${x => set('separators', x.currentTarget.checked ? [...(body.separators || []), sep] : (body.separators || []).filter(s => s !== sep))}/> <code>${sep === ' ' ? '␠' : sep}</code></label>`)}</div></div>
    <${Field} label="Алфавит значения"><select value=${body.value_charset || 'token'} onChange=${x => set('value_charset', x.currentTarget.value)}>${charsets.filter(([v]) => v !== 'custom').map(([v, l]) => html`<option value=${v}>${l}</option>`)}</select><//>
    <${Field} label="Длина значения" error=${e('min_len')}><div class="inline-pair"><input type="number" min="1" value=${body.min_len} onInput=${x => set('min_len', num(x.currentTarget.value, 0))}/> — <input type="number" min="0" value=${body.max_len || 0} onInput=${x => set('max_len', num(x.currentTarget.value, 0))}/></div><//>
    <label class="check"><input type="checkbox" checked=${!!body.allow_quotes} onChange=${x => set('allow_quotes', x.currentTarget.checked)}/> Значение может быть в кавычках</label>
    <${CaseCheck} value=${body.case_insensitive} onChange=${v => set('case_insensitive', v)} label="Ключи без учёта регистра"/>
  </div>`
  if (kind === 'phrase_value') return html`<div class="form-grid">
    <${Field} label="Фразы-триггеры" wide error=${e('phrases')}><${Chips} value=${body.phrases} onChange=${v => set('phrases', v)} placeholder="номер договора, contract no"/><//>
    <${ValuePattern} value=${body.value_pattern} onChange=${v => set('value_pattern', v)} error=${e('value_pattern')}/>
    <${CaseCheck} value=${body.case_insensitive} onChange=${v => set('case_insensitive', v)}/>
  </div>`
  if (kind === 'json_field') return html`<div class="form-grid">
    <${Field} label="Ключи JSON" wide error=${e('field_keys')}><${Chips} value=${body.field_keys} onChange=${v => set('field_keys', v)} placeholder="client_secret, private_key" mono/><//>
    <${ValuePattern} value=${body.value_pattern} onChange=${v => set('value_pattern', v)} error=${e('value_pattern')}/>
    <${CaseCheck} value=${body.case_insensitive} onChange=${v => set('case_insensitive', v)} label="Ключи без учёта регистра"/>
  </div>`
  if (kind === 'dictionary') return html`<div class="form-grid">
    <${Field} label="Термины (по одному в строке)" wide error=${e('terms')}>
      <textarea rows="6" value=${(body.terms || []).join('\n')} onInput=${x => set('terms', x.currentTarget.value.split('\n').map(s => s.trim()).filter(Boolean))} placeholder="Проект Альфа\nProject Phoenix"></textarea><//>
    <label class="check"><input type="checkbox" checked=${!!body.whole_word} onChange=${x => set('whole_word', x.currentTarget.checked)}/> Только целые слова</label>
    <${CaseCheck} value=${body.case_insensitive} onChange=${v => set('case_insensitive', v)}/>
  </div>`
  return html`<div class="form-grid">
    <${Field} label="Регулярное выражение (RE2)" wide error=${e('pattern')} hint="Именованная группа (?P<value>…) задаёт, что маскируется">
      <input class="mono" type="text" value=${body.pattern} placeholder="(?P<value>ACME-[0-9]{6})" spellcheck="false" onInput=${x => set('pattern', x.currentTarget.value)}/><//>
    <div class="field"><span class="field-label">Флаги</span><div class="check-row">${['IGNORECASE', 'MULTILINE'].map(f => html`<label class="check"><input type="checkbox" checked=${(body.flags || []).includes(f)}
      onChange=${x => set('flags', x.currentTarget.checked ? [...(body.flags || []), f] : (body.flags || []).filter(v => v !== f))}/> <code>${f}</code></label>`)}</div></div>
    <div class="field wide"><span class="field-label">Что маскировать</span>
      <div class="pill-row">
        <button type="button" class=${'pill-btn' + (!body.value_capture ? ' on' : '')} onClick=${() => set('value_capture', '')}>Всё совпадение</button>
        ${(captures || []).map(c => html`<button type="button" class=${'pill-btn mono' + (body.value_capture === c || body.value_capture === '$' + c ? ' on' : '')} onClick=${() => set('value_capture', c)}>${c}</button>`)}
      </div>
      ${errs(errors, 'recipe.custom_regex.value_capture') ? html`<small class="danger-text">${errs(errors, 'recipe.custom_regex.value_capture')}</small>` : !captures?.length && html`<small class="muted">Группы появятся после разбора шаблона.</small>`}
    </div>
  </div>`
}

// --- Playground rendering ------------------------------------------------------------

function Inspector({ sample, result, pending }) {
  const pg = result?.playground
  const mine = pg?.rule_findings || []
  const catalog = pg?.catalog_findings || []
  const conflicts = pg?.conflicts || []
  return html`<div class="inspector">
    <section><h3>Слой 1 — Это правило ${pending && html`<span class="muted small">· обновление…</span>`}</h3>
      <${Highlighted} text=${sample} spans=${mine} tone="mine"/>
      ${mine.length > 0 && html`<table class="grid compact static"><thead><tr><th>Найдено</th><th>Тип</th><th>Маскирование</th><th>Замена</th></tr></thead>
        <tbody>${mine.map((f, i) => html`<tr key=${i}><td><code>${f.text}</code></td><td>${f.entity_type}</td><td>${maskLabels[f.mask_mode] || '—'}</td><td><span class="ph">${f.mask || '—'}</span></td></tr>`)}</tbody></table>`}
      ${sample && result && !mine.length && html`<p class="muted small">Правило ничего не нашло в этом тексте.</p>`}
    </section>
    <section><h3>Слой 2 — Весь каталог и конфликты</h3>
      <${Highlighted} text=${sample} spans=${catalog.map(f => ({ ...f, tone: f.observed ? 'observed' : f.rule_id === result?.rule_id ? 'mine' : 'other' }))} tone="other"/>
      <ul class="callouts">
        ${conflicts.map((c, i) => html`<li key=${i} class=${c.kind === 'merged' ? 'info' : 'warn'}><strong>${conflictText(c)}</strong>${c.detail && html`<span class="muted small"> — ${conflictDetail(c.detail)}</span>`}</li>`)}
        ${result && mine.length > 0 && !conflicts.length && html`<li class="ok"><strong>✓ Правило побеждает чисто</strong></li>`}
        ${catalog.filter(f => f.covered_by).map((f, i) => html`<li key=${'c' + i} class="info"><code>${f.rule_id}</code> скрыто правилом <code>${f.covered_by}</code></li>`)}
      </ul>
      ${catalog.length > 0 && html`<p class="muted small">Каталог: ${catalog.map(f => f.rule_id).filter((v, i, a) => a.indexOf(v) === i).map(r => html`<a class="tag mono" href=${href(['rules', r])}>${r}</a>`)}</p>`}
    </section>
  </div>`
}

function Backtest({ rule, disabled }) {
  const [state, setState] = useState(null)
  const run = async limit => {
    setState({ loading: limit })
    try { setState({ limit, data: await apiMutate('builder.backtest', { rule, limit }) }) } catch (error) { setState({ error }) }
  }
  const d = state?.data
  return html`<section class="backtest"><h3>Бэктест по журналу</h3>
    <div class="row-actions">${[50, 200, 500].map(n => html`<button type="button" class="btn small" disabled=${disabled || !!state?.loading} onClick=${() => run(n)}>${state?.loading === n ? 'Проверка…' : `Последние ${n}`}</button>`)}</div>
    ${!can('builder.backtest') && html`<p class="muted small">Нужен доступ reveal.</p>`}
    <${ErrorNotice} error=${state?.error}/>
    ${d && html`<dl class="kpis compact">
        <div class="kpi"><dt>Потоков</dt><dd>${formatCount(d.scanned_flows)}</dd></div>
        <div class="kpi tone-ok"><dt>Добавится находок</dt><dd>+${formatCount(d.added_hits)}</dd></div>
        <div class="kpi tone-warn"><dt>Пропадёт находок</dt><dd>−${formatCount(d.removed_hits)}</dd></div></dl>
      ${(d.deltas || []).length > 0 && html`<table class="grid compact static"><thead><tr><th>Правило</th><th class="num">До</th><th class="num">После</th></tr></thead>
        <tbody>${d.deltas.map(x => html`<tr key=${x.rule_id}><td class="mono">${x.rule_id}</td><td class="num">${formatCount(x.before_count)}</td><td class="num">${formatCount(x.after_count)}</td></tr>`)}</tbody></table>`}
      <ul class="snippets">${(d.examples || []).slice(0, 30).map((x, i) => html`<li key=${i} class=${x.kind}>
        <span class=${'badge ' + (x.kind === 'added' ? 'ok' : 'warn')}>${x.kind === 'added' ? '+' : '−'} ${x.rule_id}</span>
        <a class="small mono" href=${href(['flows', x.flow_id])}>${x.flow_id.slice(0, 8)}</a> <span class="muted small mono">${x.path}</span>
        <div class="snippet">${x.before}<mark>${x.text}</mark>${x.after}</div></li>`)}</ul>
      ${!d.examples?.length && html`<p class="muted small">Изменений на этой выборке нет.</p>`}`}
  </section>`
}

// --- Page -----------------------------------------------------------------------

export function RuleBuilder({ query }) {
  const editID = query.get('id') || '', copyID = query.get('copy') || ''
  const [rule, setRule] = useState(null)
  const [loadError, setLoadError] = useState(null)
  const [idTouched, setIdTouched] = useState(false)
  // A new rule shows no validation errors until the user edits it or tries
  // to save it; a loaded rule shows them at once.
  const [touched, setTouched] = useState(false)
  const pristine = useRef('')
  const [sample, setSample] = useState(query.get('sample') || '')
  const [ctx, setCtx] = useState({ endpoint_id: query.get('endpoint') || '', path: query.get('path') || '', key: '' })
  const [result, setResult] = useState(null)
  const [pending, setPending] = useState(false)
  const [reason, setReason] = useState('')
  const [saved, setSaved] = useState('')
  const [showPattern, setShowPattern] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const meta = useApi('builder.meta')
  const m = useMutation()
  const seq = useRef(0)
  useEffect(() => {
    const id = editID || copyID
    if (!id) { const b = blankRule(); pristine.current = JSON.stringify(b); setRule(b); return }
    apiGet('builder.get', { id }).then(d => {
      const r = normalize(d.rule)
      setRule(copyID ? { ...r, id: '', title: (r.title || r.id) + ' (копия)' } : r)
      if (copyID) setIdTouched(false)
      setTouched(true)
    }, setLoadError)
  }, [editID, copyID])
  const wired = rule && wire(rule)
  const payload = JSON.stringify({ rule: wired, sample, ...ctx })
  const debounced = useDebounced(payload, 300)
  useEffect(() => {
    if (!rule || !can('builder.preview')) return
    const n = ++seq.current
    setPending(true)
    apiMutate('builder.preview', JSON.parse(debounced)).then(r => { if (n === seq.current) { setResult({ ...r, rule_id: wired.id }); setPending(false) } },
      e => { if (n === seq.current) { setResult({ valid: false, errors: [{ field: e.field || '', message: e.message }] }); setPending(false) } })
  }, [debounced])
  if (loadError) return html`<section class="page"><${ErrorNotice} error=${loadError}/><a href="#/rules">← К правилам</a></section>`
  if (!rule) return html`<section class="page"><${Loading}/></section>`
  const md = meta.data || {}
  const dirty = touched || (!!pristine.current && JSON.stringify(rule) !== pristine.current)
  const errors = dirty ? result?.errors || [] : []
  const set = (k, v) => setRule(r => ({ ...r, [k]: v }))
  const setRec = (k, v) => setRule(r => ({ ...r, recipe: { ...r.recipe, [k]: v } }))
  const setBody = (k, v) => setRule(r => ({ ...r, recipe: { ...r.recipe, [r.recipe.kind]: { ...r.recipe[r.recipe.kind], [k]: v } } }))
  const setScope = (k, v) => setRec('scope', { ...rule.recipe.scope, [k]: v })
  const setEx = (k, v) => setRec('examples', { ...rule.recipe.examples, [k]: v })
  const kind = rule.recipe.kind
  const chooseKind = k => setRule(r => ({ ...r, recipe: { ...r.recipe, kind: k, [k]: r.recipe[k] || { ...defaults[k] } } }))
  const exResults = dirty ? result?.example_results || [] : []
  const exResult = (text, want) => exResults.find(x => x.text === text && x.want_match === want)
  const failing = exResults.filter(x => !x.passed)
  const blocked = !result || pending || !result.valid || errors.length > 0 || failing.length > 0 || !wired.id || !rule.title.trim()
  const entityTypes = opts(md.entity_types)
  const sampleType = rule.recipe.entity_type || 'secret'
  const firstFinding = result?.playground?.rule_findings?.[0]
  const maskMode = rule.mask_mode || 'token'
  const save = async () => {
    setSaved('')
    setTouched(true)
    try {
      await m.run('builder.save', { rule: wired, reason })
      setSaved(wired.id)
      if (!editID) location.hash = href(['rules', 'builder'], { id: wired.id })
    } catch { /* shown */ }
  }
  const remove = async () => { try { await m.run('builder.delete', { id: editID, reason }, { id: editID }); location.hash = href(['rules'], { custom: '1' }) } catch { /* shown */ } }
  const exampleList = (k, want, label) => html`<div class="examples-col"><h3>${label}</h3>
    ${(rule.recipe.examples[k] || []).map((text, i) => { const r = exResult(text, want); return html`<div class="example-row" key=${i}>
      <span class=${'ex-badge ' + (!r ? 'idle' : r.passed ? 'ok' : 'bad')} title=${r && !r.passed ? 'Сработали: ' + ((r.got_rules || []).join(', ') || 'ничего') : ''}>${!r ? '…' : r.passed ? '✓' : '✗'}</span>
      <input class="mono" type="text" value=${text} onInput=${e => { const n = [...rule.recipe.examples[k]]; n[i] = e.currentTarget.value; setEx(k, n) }}/>
      <button type="button" class="icon" aria-label="В Playground" title="Подставить в Playground" onClick=${() => setSample(text)}>↗</button>
      <button type="button" class="icon" aria-label="Удалить" onClick=${() => setEx(k, rule.recipe.examples[k].filter((_, j) => j !== i))}>×</button></div>` })}
    <div class="row-actions"><button type="button" class="btn small" onClick=${() => setEx(k, [...(rule.recipe.examples[k] || []), ''])}>+ Пример</button>
      ${sample && html`<button type="button" class="btn small" onClick=${() => setEx(k, [...(rule.recipe.examples[k] || []), sample.slice(0, 500)])}>+ Из Playground</button>`}</div>
  </div>`
  return html`<section class="page full builder-page">
    <header class="page-head"><div><a class="back" href="#/rules">← Правила</a>
      <h1>${editID ? 'Правило ' + (rule.title || editID) : 'Новое правило'}</h1>
      ${query.get('from') && html`<p class="muted small">Контекст: правило <a href=${href(['rules', query.get('from')])}><code>${query.get('from')}</code></a></p>`}</div>
      <span class="spacer"></span>
      ${editID && can('builder.delete') && (confirmDelete ? html`<button type="button" class="btn danger" disabled=${m.busy} onClick=${remove}>Удалить правило?</button>`
        : html`<button type="button" class="btn" onClick=${() => setConfirmDelete(true)}>Удалить</button>`)}
    </header>
    <div class="builder-grid">
      <div class="builder-left">
        <${Card} n="1" title="Основное">
          <div class="form-grid">
            <${Field} label="Название" error=${errs(errors, 'title')}><input type="text" value=${rule.title} placeholder="Ключ API ACME" onInput=${e => set('title', e.currentTarget.value)}/><//>
            <${Field} label="ID" error=${errs(errors, 'id')} hint=${editID ? 'Не меняется после создания' : 'Строится из названия'}>
              <input class="mono" type="text" value=${editID || idTouched ? rule.id : slug(rule.title)} disabled=${!!editID} onInput=${e => { setIdTouched(true); set('id', e.currentTarget.value) }}/><//>
            <${Field} label="Группа" error=${errs(errors, 'group')}><input type="text" list="builder-groups" value=${rule.group} placeholder="custom" onInput=${e => set('group', e.currentTarget.value)}/>
              <datalist id="builder-groups">${opts(md.groups).map(g => html`<option value=${g.id}>${g.label}</option>`)}</datalist><//>
            <${Field} label="Категория" group labelId="builder-category"><${Segmented} small labelledBy="builder-category" value=${rule.category} onChange=${v => set('category', v)}
              options=${(md.categories ? uniqueOpts(md.categories).map(o => o.id) : ['SECRETS', 'PII']).map(c => [c, categoryLabels[c] || c])}/><//>
            <${Field} label="Уровень приоритета" group labelId="builder-tier" hint="structured > vendor > contextual > generic при перекрытии">
              <${Segmented} small labelledBy="builder-tier" value=${rule.tier} onChange=${v => set('tier', v)}
                options=${(md.tiers ? uniqueOpts(md.tiers) : opts(['vendor', 'contextual', 'generic'])).map(t => [t.id, t.id, '', t.hint])}/><//>
            <${Field} label="Действие" group labelId="builder-action"><${Segmented} small labelledBy="builder-action" value=${rule.action} onChange=${v => set('action', v)}
              options=${[['enforce', 'Enforce', 'mask'], ['observe', 'Observe', 'observe'], ['disabled', 'Off']].map(([v, l, t]) => [v, l, t, actionTitles[v]])}/><//>
            <${Field} label="Описание" wide><input type="text" value=${rule.description} onInput=${e => set('description', e.currentTarget.value)}/><//>
            <${Field} label="Теги" wide><${Chips} value=${rule.tags} onChange=${v => set('tags', v)}/><//>
          </div>
        <//>
        <${Card} n="2" title="Рецепт детектора">
          <div class="recipe-pills" role="radiogroup" aria-label="Рецепт">${recipes.filter(([k]) => !md.recipe_kinds || md.recipe_kinds.includes(k)).map(([k, l, hint]) => html`
            <button type="button" role="radio" aria-checked=${kind === k} class=${'recipe-pill' + (kind === k ? ' on' : '')} title=${hint} onClick=${() => chooseKind(k)}><strong>${l}</strong><span class="small muted">${hint}</span></button>`)}</div>
          <${RecipeBody} kind=${kind} body=${rule.recipe[kind]} set=${setBody} errors=${errors} captures=${result?.capture_names}/>
          <details class="compiled" open=${showPattern} onToggle=${e => setShowPattern(e.currentTarget.open)}>
            <summary class="muted small">Скомпилированный RE2 (только чтение)</summary>
            <pre class="code small">${result?.generated_pattern || '—'}</pre>
          </details>
        <//>
        <${Card} n="3" title="Защита от ложных и маскирование">
          <div class="form-grid">
            <${Field} label="Тип сущности" error=${errs(errors, 'recipe.entity_type')}>
              <select value=${rule.recipe.entity_type} onChange=${e => setRec('entity_type', e.currentTarget.value)}>
                <option value="">— по категории —</option>${entityTypes.map(t => html`<option value=${t.id}>${t.label}</option>`)}</select><//>
            <${Field} label="Маскирование" group labelId="builder-mask" hint=${maskTitles[maskMode] + '. Alias недоступен: у своих правил нет пула или генератора псевдонимов'}>
              <${Segmented} small labelledBy="builder-mask" value=${maskMode} onChange=${v => set('mask_mode', v === 'token' ? '' : v)}
                options=${[['token', maskLabels.token, '', maskTitles.token], ['redact', maskLabels.redact, '', maskTitles.redact]]}/><//>
            <div class="field mask-preview"><span class="field-label">Как будет замаскировано</span>
              <div><span class="ph">${firstFinding?.mask || (maskMode === 'redact' ? `[${sampleType.toUpperCase()}]` : `[dlp:${sampleType}:a1B2c3]`)}</span></div></div>
            <${Field} label="Граница"><select value=${rule.recipe.boundary} onChange=${e => setRec('boundary', e.currentTarget.value)}>
              <option value="">по умолчанию</option>${opts(md.boundaries).map(b => html`<option value=${b.id}>${b.label}</option>`)}</select><//>
            <${Field} label="Мин. длина"><input type="number" min="0" value=${rule.recipe.min_length} onInput=${e => setRec('min_length', num(e.currentTarget.value, 0))}/><//>
            <${Field} label=${`Мин. энтропия: ${Number(rule.recipe.min_entropy || 0).toFixed(1)}`} error=${errs(errors, 'recipe.min_entropy')} hint="0 — не проверять; 3.5+ отсекает словарные слова">
              <input type="range" min="0" max="5" step="0.1" value=${rule.recipe.min_entropy || 0} onInput=${e => setRec('min_entropy', Number(e.currentTarget.value))}/><//>
            <div class="field wide"><span class="field-label">Встроенные валидаторы</span><div class="check-row">
              ${(md.checks ? opts(md.checks) : fallbackChecks.map(c => ({ id: c, label: c }))).map(c => html`<label class="check" title=${c.hint}><input type="checkbox" checked=${rule.recipe.checks.includes(c.id)}
                onChange=${e => setRec('checks', e.currentTarget.checked ? [...rule.recipe.checks, c.id] : rule.recipe.checks.filter(x => x !== c.id))}/> <code>${c.id}</code></label>`)}</div></div>
            <${Field} label="Ключевые слова рядом" hint="Совпадение засчитывается, если рядом есть слово"><${Chips} value=${rule.recipe.keywords} onChange=${v => setRec('keywords', v)}/><//>
            <${Field} label="Стоп-слова рядом (negative)"><${Chips} value=${rule.recipe.negative_keywords} onChange=${v => setRec('negative_keywords', v)}/><//>
            <label class="check wide"><input type="checkbox" checked=${rule.recipe.use_default_dampeners} onChange=${e => setRec('use_default_dampeners', e.currentTarget.checked)}/> Игнорировать примеры/документацию (example, sample, dummy, пример…)</label>
            <${Field} label="Свои гасители контекста"><${Chips} value=${rule.recipe.context_dampeners} onChange=${v => setRec('context_dampeners', v)}/><//>
            <${Field} label="Allowlist (не маскировать)"><${Chips} value=${rule.recipe.allowlist} onChange=${v => setRec('allowlist', v)} mono/><//>
            <${Field} label="Banlist (всегда маскировать)"><${Chips} value=${rule.recipe.banlist} onChange=${v => setRec('banlist', v)} mono/><//>
            <${Field} label="Stopwords" hint=${md.wordlists?.length ? 'Словари: ' + opts(md.wordlists).map(w => w.id).join(', ') : ''}><${Chips} value=${rule.recipe.stopwords} onChange=${v => setRec('stopwords', v)} suggestions=${opts(md.wordlists)}/><//>
            <h3 class="wide">Область</h3>
            <${Field} label="Эндпоинты" hint="Пусто — все"><${Chips} value=${rule.recipe.scope.endpoints} onChange=${v => setScope('endpoints', v)} suggestions=${opts(md.endpoints)} mono/><//>
            <${Field} label="JSON-пути"><${Chips} value=${rule.recipe.scope.paths} onChange=${v => setScope('paths', v)} placeholder="$.messages[*].content" mono/><//>
            <${Field} label="Исключить пути"><${Chips} value=${rule.recipe.scope.exclude_paths} onChange=${v => setScope('exclude_paths', v)} mono/><//>
          </div>
        <//>
        <${Card} n="4" title="Встроенные юнит-тесты" hint=${exResults.length ? `${exResults.length - failing.length}/${exResults.length} проходят` : ''}>
          <div class="examples-grid">${exampleList('match', true, 'Должно сработать (Match)')}${exampleList('skip', false, 'Должно пропустить (Skip)')}</div>
        <//>
        <div class="savebar sticky-bottom" role="region" aria-label="Сохранение правила">
          ${errors.length > 0 && html`<ul class="error-list">${errors.map((e, i) => html`<li key=${i}>${e.field && html`<code>${e.field}</code> `}${e.message}</li>`)}</ul>`}
          ${failing.length > 0 && html`<span class="danger-text small">Не проходят примеры: ${failing.length}</span>`}
          <${ReasonField} value=${reason} onChange=${setReason}/>
          <button type="button" class="btn primary" disabled=${blocked || m.busy || !can('builder.save')} onClick=${save}>${m.busy ? 'Сохранение…' : editID ? 'Сохранить правило' : 'Создать правило'}</button>
          <${ErrorNotice} error=${m.error}/>
          ${saved && html`<${Notice} tone="ok">Правило <a href=${href(['rules', saved])}><code>${saved}</code></a> сохранено и применено.<//>`}
        </div>
      </div>
      <aside class="builder-right">
        <section class="builder-card playground">
          <header><h2>Live Playground</h2>${pending ? html`<span class="muted small">проверка…</span>` : result && dirty && html`<span class=${'badge ' + (result.valid ? 'ok' : 'danger')}>${result.valid ? 'валидно' : 'ошибка'}</span>`}</header>
          <textarea class="mono" rows="7" placeholder="Текст / код / JSON для проверки" value=${sample} onInput=${e => setSample(e.currentTarget.value)}></textarea>
          <div class="inline-trio">
            <select value=${ctx.endpoint_id} onChange=${e => setCtx({ ...ctx, endpoint_id: e.currentTarget.value })} aria-label="Эндпоинт">
              <option value="">Эндпоинт: любой</option>${uniqueOpts(md.endpoints).map(e => html`<option value=${e.id}>${e.label}</option>`)}</select>
            <input class="mono" type="text" placeholder="JSON Path" value=${ctx.path} onInput=${e => setCtx({ ...ctx, path: e.currentTarget.value })}/>
            <input class="mono" type="text" placeholder="Key" value=${ctx.key} onInput=${e => setCtx({ ...ctx, key: e.currentTarget.value })}/>
          </div>
          ${!can('builder.preview') ? html`<${Notice}>Для Playground нужен доступ edit.<//>` : html`<${Inspector} sample=${sample} result=${dirty ? result : result && { ...result, errors: [] }} pending=${pending}/>`}
          <${Backtest} rule=${wired} disabled=${!result?.valid || !can('builder.backtest')}/>
        </section>
      </aside>
    </div>
  </section>`
}
