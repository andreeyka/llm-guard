// Rule health: renders an engine AuditReport (dead and shadowed rules,
// expected tier fallbacks, conflicts, example failures, metadata gaps,
// costs) and journal rule costs.
import { useState } from './vendor/preact-htm.js'
import { html, href, useApi, can, Kpi, Notice, Loading, ErrorNotice, formatCount, formatDuration, plural } from './lib.js'

const conflictKinds = {
  type_mismatch: 'Конфликт типа сущности', category_mismatch: 'Конфликт категории', partial_overlap: 'Частичное перекрытие',
  duplicate_pattern: 'Одинаковый шаблон', merged: 'Слияние', shadowed: 'Перекрытие',
}
// The engine reports in English; the console speaks Russian.
const auditTexts = {
  'the spans cross: resolution keeps one and drops the other whole': 'Совпадения пересекаются: при разрешении одно сохраняется, второе отбрасывается целиком',
  'the rules detect exactly the same values': 'Правила находят в точности одни и те же значения',
  'the rules share a pattern but differ in checks, keywords or layout': 'У правил общий шаблон, но разные проверки, ключевые слова или разметка',
  'every value it finds is shadowed': 'Все найденные значения забирают другие правила',
  'wins none of its own match examples': 'Не побеждает ни в одном своём примере Match',
}
export const auditText = t => {
  if (!t) return ''
  if (auditTexts[t]) return auditTexts[t]
  if (t.startsWith('does not compile: ')) return 'Не компилируется: ' + t.slice(18)
  return t.replace(/^(\S+) vs (\S+)$/, '$1 против $2')
}
const missingNames = { examples: 'примеры', group: 'группа', title: 'название', description: 'описание' }

export const ruleLink = id => html`<a class="mono" href=${href(['rules', id])}>${id}</a>`
// playgroundLink opens the Playground with the probe text and rules to inspect.
export const playgroundLink = (sample, rules) => href(['playground'], { sample: sample || '', rules: (rules || []).filter(Boolean).join(',') })
const Sample = ({ text }) => html`<code class="sample" title=${text}>${text || '—'}</code>`

function Table({ title, hint, rows, head, children, empty = 'Проблем нет.' }) {
  return html`<section class="report-section"><h3>${title} <span class="count">${formatCount(rows)}</span></h3>
    ${hint && html`<p class="muted small">${hint}</p>`}
    ${rows ? html`<div class="table-scroll"><table class="grid compact static"><thead><tr>${head.map(h => html`<th>${h}</th>`)}</tr></thead><tbody>${children}</tbody></table></div>`
      : html`<p class="muted small">${empty}</p>`}</section>`
}

// AuditKpis summarizes a report in one row of tiles. Expected fallbacks are
// counted apart: they are how tiers work, not a problem.
export function AuditKpis({ audit, costs }) {
  const s = audit.summary || {}
  const fallbacks = s.fallback_count ?? (audit.fallbacks || []).length
  return html`<dl class="kpis">
    <${Kpi} label="Критичные" value=${formatCount(s.critical_count || 0)} tone=${s.critical_count ? 'danger' : 'ok'}/>
    <${Kpi} label="Предупреждения" value=${formatCount(s.warning_count || 0)} tone=${s.warning_count ? 'warn' : ''}/>
    <${Kpi} label="Мёртвые / затенённые" value=${`${formatCount((audit.dead_rules || []).length)} / ${formatCount((audit.shadowed || []).length)}`}/>
    <${Kpi} label="Ожидаемые уступки" value=${formatCount(fallbacks)} note="vendor > generic, не проблема"/>
    <${Kpi} label="Ошибки примеров" value=${formatCount((audit.example_failures || []).length)} tone=${(audit.example_failures || []).length ? 'danger' : ''}/>
    <${Kpi} label="Проверено" value=${formatCount(audit.audited || 0)} note=${`${plural(audit.audited || 0, 'правило', 'правила', 'правил')} из ${formatCount(audit.total_rules || 0)} · проб ${formatCount(audit.probes || 0)}`}/>
    ${costs && html`<${Kpi} label="Дороже всех" value=${costs[0] ? html`<span class="mono small">${costs[0].rule_id || costs[0].rule}</span>` : '—'}/>`}
  </dl>`
}

// AuditTables lists every finding of a report; `playable` adds Проверка links.
export function AuditTables({ audit, playable = can('rules.playground') }) {
  const conflicts = [...(audit.conflicts || [])].sort((a, b) => (b.critical ? 1 : 0) - (a.critical ? 1 : 0) || b.count - a.count)
  const fallbacks = audit.fallbacks || []
  return html`
    <${Table} title="Конфликты и перекрытия" rows=${conflicts.length} head=${['', 'Вид', 'Правила', 'Пример', 'Детали', 'Раз', '']}
      hint="Несколько правил находят один и тот же фрагмент по-разному. Критичные — разные типы или категории.">
      ${conflicts.map((c, i) => html`<tr key=${i}>
        <td>${c.critical ? html`<span class="badge danger">Критично</span>` : html`<span class="badge warn">Внимание</span>`}</td>
        <td>${conflictKinds[c.kind] || c.kind}</td>
        <td>${(c.rules || []).map((r, j) => html`${j ? html` <span class="muted">и</span> ` : ''}${ruleLink(r)}`)}</td>
        <td class="truncate"><${Sample} text=${c.sample}/></td>
        <td class="small">${auditText(c.detail)}</td><td class="num">${formatCount(c.count)}</td>
        <td>${playable && html`<a class="btn small" href=${playgroundLink(c.sample, c.rules)}>Открыть в «Проверке»</a>`}</td>
      </tr>`)}
    <//>
    <${Table} title="Затенённые правила" rows=${(audit.shadowed || []).length} head=${['Правило', 'Уступает правилу', 'Тип / категория', 'Пример', 'Раз', '']}
      hint="Совпадения правила забирает другое правило, которое не является его штатным запасным уровнем.">
      ${(audit.shadowed || []).map((s, i) => html`<tr key=${i}>
        <td>${ruleLink(s.rule_id)}${s.observe && html` <span class="badge info">наблюдение</span>`}</td><td>${ruleLink(s.shadowed_by)}</td>
        <td>${s.same_type ? html`<span class="badge ok">тот же тип</span>` : html`<span class="badge warn">другой тип</span>`} ${!s.same_category && html`<span class="badge danger">другая категория</span>`}</td>
        <td class="truncate"><${Sample} text=${s.sample}/></td><td class="num">${formatCount(s.count)}</td>
        <td>${playable && s.sample && html`<a class="btn small" href=${playgroundLink(s.sample, [s.rule_id, s.shadowed_by])}>Открыть в «Проверке»</a>`}</td>
      </tr>`)}
    <//>
    <${Table} title="Мёртвые правила" rows=${(audit.dead_rules || []).length} head=${['Правило', 'Причина', 'Перекрыто']}
      hint="Правила, которые не находят ничего ни в своих примерах, ни в пробах.">
      ${(audit.dead_rules || []).map(d => html`<tr key=${d.rule_id}><td>${ruleLink(d.rule_id)}</td><td class="small">${auditText(d.reason)}</td>
        <td>${(d.shadowed_by || []).map(ruleLink)}</td></tr>`)}
    <//>
    <${Table} title="Ошибки примеров" rows=${(audit.example_failures || []).length} head=${['Правило', 'Ожидалось', 'Пример', 'Сработали', '']}>
      ${(audit.example_failures || []).map((f, i) => html`<tr key=${i}><td>${ruleLink(f.rule_id)}</td>
        <td>${f.want_match ? html`<span class="badge ok">Match</span>` : html`<span class="badge muted">Skip</span>`}</td>
        <td class="truncate"><${Sample} text=${f.example}/></td><td>${(f.got_rules || []).length ? f.got_rules.map(ruleLink) : html`<span class="muted">ничего</span>`}</td>
        <td>${playable && html`<a class="btn small" href=${playgroundLink(f.example, [f.rule_id, ...(f.got_rules || [])].slice(0, 4))}>Открыть в «Проверке»</a>`}</td></tr>`)}
    <//>
    <${Table} title="Неполные метаданные" rows=${(audit.missing_metadata || []).length} head=${['Правило', 'Не хватает']}>
      ${(audit.missing_metadata || []).map(m => html`<tr key=${m.rule_id}><td>${ruleLink(m.rule_id)}</td><td>${m.missing.map(x => html`<span class="tag">${missingNames[x] || x}</span>`)}</td></tr>`)}
    <//>
    ${fallbacks.length > 0 && html`<details class="report-section fallbacks"><summary><h3>Ожидаемые уступки уровней <span class="count">${formatCount(fallbacks.length)}</span></h3></summary>
      <p class="muted small">Правило более общего уровня уступает правилу той же категории и более высокого уровня (vendor > contextual > generic): так и задумано, это не предупреждение.</p>
      <div class="table-scroll"><table class="grid compact static"><thead><tr><th>Правило</th><th>Уступает правилу</th><th>Пример</th><th>Раз</th><th></th></tr></thead>
        <tbody>${fallbacks.map((f, i) => html`<tr key=${i}><td>${ruleLink(f.rule_id)}</td><td>${ruleLink(f.shadowed_by)}</td>
          <td class="truncate"><${Sample} text=${f.sample}/></td><td class="num">${formatCount(f.count)}</td>
          <td>${playable && f.sample && html`<a class="btn small" href=${playgroundLink(f.sample, [f.rule_id, f.shadowed_by])}>Открыть в «Проверке»</a>`}</td></tr>`)}</tbody></table></div>
    </details>`}
    ${(audit.costs || []).length > 0 && html`<${Table} title="Стоимость на пробах" rows=${audit.costs.length} head=${['Правило', 'Время', 'На КиБ', 'Кандидатов']}>
      ${[...audit.costs].sort((a, b) => b.ns - a.ns).slice(0, 25).map(c => html`<tr key=${c.rule_id}><td>${ruleLink(c.rule_id)}</td>
        <td class="num">${formatDuration(c.ns)}</td><td class="num">${formatDuration(c.ns_per_kib)}</td><td class="num">${formatCount(c.candidates)}</td></tr>`)}
    <//>`}`}

// JournalCosts shows sampled runtime costs from GET rule-costs.
function JournalCosts({ costs }) {
  const rows = [...(costs.rules || [])].sort((a, b) => b.ns - a.ns).slice(0, 25)
  const total = rows.reduce((s, c) => s + c.ns, 0) || 1
  return html`<${Table} title="Стоимость правил в трафике (CPU / сканирования / кандидаты)" rows=${rows.length} head=${['Правило', 'Режим', 'На поле', 'Доля', 'Сканирований', 'Кандидатов']}
    hint=${`Замеряется один вызов из ${costs.sample_rate || 1}.`} empty="Нет замеров: каталог ещё не обрабатывал запросы.">
    ${rows.map(c => html`<tr key=${c.rule + c.mode}><td>${ruleLink(c.rule)}</td><td>${c.mode}</td>
      <td class="num">${formatDuration(c.scans ? c.ns / c.scans : NaN)}</td><td class="num">${Math.round(c.ns / total * 100)}%</td>
      <td class="num">${formatCount(c.scans)}</td><td class="num">${formatCount(c.candidates)}</td></tr>`)}
  <//>`
}

export function HealthTab({ embedded = false }) {
  const [opts, setOpts] = useState({ include_disabled: false, run_cost: false })
  const [tick, setTick] = useState(0)
  const audit = useApi('rules.health', { include_disabled: opts.include_disabled || undefined, run_cost: opts.run_cost || undefined }, tick)
  const costs = useApi('analytics.costs')
  const top = [...(costs.data?.rules || [])].sort((a, b) => b.ns - a.ns)
  return html`<div class=${'health' + (embedded ? ' rules-subview' : '')}>
    ${embedded && html`<header class="page-head"><div><h1>Диагностика</h1>
      <p class="muted">Проверка конфликтов, перекрытий, примеров и стоимости правил.</p></div></header>`}
    <div class="toolbar flat">
      <label class="check"><input type="checkbox" checked=${opts.include_disabled} onChange=${e => setOpts({ ...opts, include_disabled: e.currentTarget.checked })}/> Включая выключенные</label>
      <label class="check"><input type="checkbox" checked=${opts.run_cost} onChange=${e => setOpts({ ...opts, run_cost: e.currentTarget.checked })}/> Замерить стоимость на пробах</label>
      <button type="button" class="btn" disabled=${audit.loading} onClick=${() => setTick(t => t + 1)}>${audit.loading ? 'Проверка…' : 'Перепроверить'}</button>
      <a class="btn" href=${href(['rule-report'])}>Анализ по журналу</a>
    </div>
    ${audit.error ? html`<${ErrorNotice} error=${audit.problem || audit.error}/>` : !audit.data ? html`<${Loading}/>` : html`
      <${AuditKpis} audit=${audit.data} costs=${top.length ? top.map(c => ({ rule_id: c.rule })) : null}/>
      ${!audit.data.summary?.critical_count && !audit.data.summary?.warning_count && html`<${Notice} tone="ok">Каталог чист: конфликтов и мёртвых правил нет.<//>`}
      <${AuditTables} audit=${audit.data}/>`}
    ${costs.data && html`<${JournalCosts} costs=${costs.data}/>`}
  </div>`
}
