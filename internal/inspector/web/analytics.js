// Rule analytics: what one rule finds over the journal window, and a report
// over all rules that points at the ones worth a look.
import { useState } from './vendor/preact-htm.js'
import { html, href, useFetch, sendJSON, formatCount, formatDuration, formatTime, ReasonField, Notice, Loading } from './lib.js'
import { VerdictExamples } from './verdict-examples.js'
import { changeException, changeError } from './exceptions.js'
import { consoleFile, PromoteDialog } from './rule-promote.js'
import { RuleHits } from './rules.js'

const pct = (n, d) => d > 0 ? Math.round(n / d * 100) : 0
const share = (n, d) => d > 0 ? `${pct(n, d)}%` : '—'
const requestMatches = s => s.masked + s.observed + s.lost

// --- Daily chart --------------------------------------------------------------

// fillDays turns the days with hits into a continuous axis from the first one to today.
function fillDays(days) {
  if (!days.length) return []
  const byDay = Object.fromEntries(days.map(d => [d.day, d]))
  const out = []
  const end = new Date(new Date().toISOString().slice(0, 10) + 'T00:00:00Z')
  for (let t = new Date(days[0].day + 'T00:00:00Z'); t <= end && out.length < 400; t.setUTCDate(t.getUTCDate() + 1)) {
    const day = t.toISOString().slice(0, 10)
    out.push(byDay[day] || { day, masked: 0, observed: 0, restored: 0 })
  }
  return out
}

const dayFmt = new Intl.DateTimeFormat('ru-RU', { day: 'numeric', month: 'short', timeZone: 'UTC' })
const dayLabel = d => dayFmt.format(new Date(d + 'T00:00:00Z'))
const niceMax = n => {
  if (n <= 4) return Math.max(n, 1)
  const p = 10 ** Math.floor(Math.log10(n))
  return [1, 2, 2.5, 5, 10].map(m => m * p).find(v => v >= n)
}

// DailyChart stacks masked and observed request hits per day: one baseline,
// a 2px surface gap between segments, rounded data ends, hover per column.
function DailyChart({ days }) {
  const [hover, setHover] = useState(null)
  const data = fillDays(days)
  if (!data.length) return null
  const W = 720, H = 180, left = 40, bottom = 22, top = 8
  const max = niceMax(Math.max(...data.map(d => d.masked + d.observed)))
  const slot = (W - left) / data.length
  const bar = Math.min(24, Math.max(2, slot * 0.6))
  const y = v => top + (H - top - bottom) * (1 - v / max)
  const base = y(0)
  const ticks = [0, max / 2, max].map(v => Math.round(v))
  const every = Math.ceil(data.length / 8)
  const series = [['masked', 'Замаскировано'], ['observed', 'Наблюдение']]
  const shown = series.filter(([k]) => data.some(d => d[k] > 0))
  const h = hover != null ? data[hover] : null
  return html`<figure class="chart">
    <figcaption class="chart-head"><span>Срабатывания в запросах по дням</span>
      ${shown.length > 1 && html`<span class="legend">${shown.map(([k, label]) => html`<span><i class=${'sw ' + k}></i>${label}</span>`)}</span>`}
    </figcaption>
    <div class="chart-box">
      <svg viewBox=${`0 0 ${W} ${H}`} role="img" aria-label="Срабатывания по дням" onMouseLeave=${() => setHover(null)}>
        ${ticks.map(v => html`<g><line class="grid" x1=${left} x2=${W} y1=${y(v)} y2=${y(v)}/><text class="tick" x=${left - 6} y=${y(v) + 4} text-anchor="end">${formatCount(v)}</text></g>`)}
        ${data.map((d, i) => {
          const x = left + i * slot + (slot - bar) / 2
          let cursor = base
          const segs = []
          series.forEach(([k], j) => {
            if (!d[k]) return
            const hgt = base - y(d[k])
            const topSeg = !series.slice(j + 1).some(([n]) => d[n] > 0)
            const yy = cursor - hgt
            // Every segment but the lowest leaves a 2px surface gap below it.
            const gap = cursor < base ? 2 : 0
            segs.push(html`<path class=${'seg ' + k} d=${colPath(x, yy, bar, Math.max(hgt - gap, 1), topSeg ? Math.min(4, bar / 2) : 0)}/>`)
            cursor = yy
          })
          return html`<g key=${d.day} onMouseEnter=${() => setHover(i)}>
            <rect class="hit" x=${left + i * slot} y=${top} width=${slot} height=${H - top - bottom}/>
            ${segs}
            ${(i % every === 0) && html`<text class="tick" x=${x + bar / 2} y=${H - 6} text-anchor="middle">${dayLabel(d.day)}</text>`}
          </g>`
        })}
      </svg>
      ${h && html`<div class="tooltip" style=${{ left: `${(left + (hover + 0.5) * slot) / W * 100}%` }}>
        <strong>${dayLabel(h.day)}</strong>
        ${series.map(([k, label]) => html`<span><i class=${'sw ' + k}></i>${label}: ${formatCount(h[k])}</span>`)}
        ${h.restored > 0 && html`<span class="muted">Восстановлено в ответах: ${formatCount(h.restored)}</span>`}
      </div>`}
    </div>
    <details class="table-view"><summary class="muted small">Таблица</summary>
      <table class="grid compact"><thead><tr><th>День</th><th class="num">Замаскировано</th><th class="num">Наблюдение</th><th class="num">Восстановлено</th></tr></thead>
        <tbody>${data.filter(d => d.masked + d.observed + d.restored > 0).map(d => html`<tr><td>${dayLabel(d.day)}</td>
          <td class="num">${formatCount(d.masked)}</td><td class="num">${formatCount(d.observed)}</td><td class="num">${formatCount(d.restored)}</td></tr>`)}</tbody></table>
    </details>
  </figure>`
}

// colPath is a column with a rounded top and a square base.
function colPath(x, y, w, h, r) {
  r = Math.min(r, h)
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`
}

// Breakdown is a single-series horizontal bar list; the heading names it.
function Breakdown({ title, items, empty, render = k => k }) {
  const max = Math.max(1, ...items.map(i => i.count))
  const total = items.reduce((s, i) => s + i.count, 0)
  return html`<section class="breakdown"><h3>${title}</h3>
    ${!items.length ? html`<p class="muted small">${empty || 'Нет данных.'}</p>` : html`<ul>${items.map(i => html`<li title=${`${i.key}: ${formatCount(i.count)} (${share(i.count, total)})`}>
      <span class="label truncate">${render(i.key)}</span>
      <span class="hbar"><span style=${{ width: Math.max(2, i.count / max * 100) + '%' }}></span></span>
      <span class="num">${formatCount(i.count)}</span></li>`)}</ul>`}
  </section>`
}

// --- Values -------------------------------------------------------------------

const verdictLabels = { false_positive: ['Ложное', 'danger'], confirmed: ['Верное', 'ok'] }

function ValueRow({ v, rule, total, control, onChanged, canBan, canPromote, whole, version }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [action, setAction] = useState('')
  const [reason, setReason] = useState('')
  const mark = verdict => {
    setBusy(true)
    setError(null)
    sendJSON('PUT', `/api/v1/rules/${encodeURIComponent(rule.id)}/verdicts`, { value: v.value, verdict: v.verdict === verdict ? '' : verdict, flow: v.example_flow || v.last_flow, hit: v.example_hit || v.last_hit })
      .then(() => { setBusy(false); onChanged() }, e => { setBusy(false); setError(e.message) })
  }
  // The value goes to the rule's banlist through the console, like a save in the editor.
  const ban = () => {
    setBusy(true)
    setError(null)
    sendJSON('GET', `/api/v1/rules/${encodeURIComponent(rule.id)}/source`).then(src => {
      const model = { ...src.model, banlist: [...new Set([...(src.model.banlist || []), v.example])] }
      return sendJSON('PUT', `/api/v1/rules/${encodeURIComponent(rule.id)}`, { source: JSON.stringify(model), version: src.version, create: false, reason: reason.trim() || undefined })
    }).then(() => sendJSON('PUT', `/api/v1/rules/${encodeURIComponent(rule.id)}/verdicts`, { value: v.value, verdict: 'false_positive', flow: v.example_flow || v.last_flow, hit: v.example_hit || v.last_hit }))
      .then(() => { setBusy(false); setAction(''); setReason(''); onChanged('Значение добавлено в banlist правила и отмечено как ложное.') }, e => { setBusy(false); setError(e.data?.error?.message || e.message) })
  }
  const exclude = async () => {
    setBusy(true)
    setError(null)
    try {
      await changeException('POST', { value: v.example }, reason)
      setAction('')
      setReason('')
      onChanged('Значение добавлено в общие исключения.')
    } catch (e) { setError(changeError(e)) }
    finally { setBusy(false) }
  }
  const t = formatTime(v.last_seen)
  const [label, tone] = verdictLabels[v.verdict] || []
  return html`<tr>
    <td class="value-cell">${v.example ? html`<code title=${'Отпечаток ' + v.value}>${v.example}</code>` : html`<code class="muted" title="Значение не хранится: journal.store_originals выключен">#${v.value.slice(0, 8)}</code>`}
      ${label && html` <span class=${'badge ' + tone}>${label}</span>`}</td>
    <td class="num">${formatCount(v.count)}</td>
    <td class="num muted">${share(v.count, total)}</td>
    <td class="num">${formatCount(v.flows)}</td>
    <td><a href=${href(['flows', v.last_flow, 'findings', v.last_hit])}>${t.time}</a> <span class="muted small">${t.date}</span></td>
    ${control && html`<td class="value-actions">
      <button type="button" class=${'btn small' + (v.verdict === 'false_positive' ? ' pressed' : '')} disabled=${busy} aria-pressed=${v.verdict === 'false_positive'} onClick=${() => mark('false_positive')}
        title="Это не секрет и не персональные данные">Ложное</button>
      <button type="button" class=${'btn small' + (v.verdict === 'confirmed' ? ' pressed' : '')} disabled=${busy} aria-pressed=${v.verdict === 'confirmed'} onClick=${() => mark('confirmed')}
        title="Правило нашло то, что нужно">Верное</button>
      ${canPromote && v.verdict && v.example && html`<${VerdictExamples} key=${v.verdict + version} rule=${rule.id} canBan=${canBan} onSaved=${onChanged}
        mark=${{ ...v, flow_id: v.example_flow || v.last_flow, hit_id: v.example_hit || v.last_hit }}/>`}
      ${canBan && html`<button type="button" class="btn small" disabled=${busy || !!action} onClick=${() => setAction('ban')}
        title="Добавить значение в banlist правила">Не маскировать</button>`}
      ${whole && v.example && html`<button type="button" class="btn small" disabled=${busy || !!action} onClick=${() => setAction('exclude')}>Исключить для всех правил</button>`}
      ${action && html`<div class="row-actions">
        <${ReasonField} value=${reason} onChange=${setReason}/>
        <button type="button" class="btn small" disabled=${busy} onClick=${action === 'ban' ? ban : exclude}>${action === 'ban' ? 'Добавить в banlist' : 'Добавить в общие исключения'}</button>
        <button type="button" class="btn small" disabled=${busy} onClick=${() => { setReason(''); setAction('') }}>Отмена</button></div>`}
      ${error && html`<span class="small danger-text">${error}</span>`}
    </td>`}
  </tr>`
}

// --- Rule page ----------------------------------------------------------------

const states = { enforce: ['Маскирует', 'ok'], observe: ['Наблюдение', 'info'], disabled: ['Отключено', 'muted'] }

function Tile({ label, value, note, tone }) {
  return html`<div class=${tone ? 'tone-' + tone : ''}><dt>${label}</dt><dd>${value}</dd>${note && html`<small class="muted">${note}</small>`}</div>`
}

// wholeValue tells whether the rule hides its whole value as one part. Only
// then is a found text the value the banlist compares against.
const wholeValue = model => {
  const l = model?.layout
  return !!l && !l.format && l.parts?.length === 1 && l.parts[0].hide?.capture === '$value'
}

function Analytics({ rule, control, onRuleChanged }) {
  const [tick, setTick] = useState(0)
  const [saved, setSaved] = useState('')
  const a = useFetch(`/api/v1/rules/${encodeURIComponent(rule.id)}/analytics?top=20`, tick)
  const costs = useFetch('/api/v1/rule-costs')
  const source = useFetch(control && rule.active ? `/api/v1/rules/${encodeURIComponent(rule.id)}/source` : null, tick)
  if (a.error) return html`<${Notice} tone="danger">${a.error}<//>`
  if (!a.data) return html`<${Loading}/>`
  const d = a.data
  const canPromote = control && rule.active && d.examples_kept && !!source.data
  const whole = canPromote && wholeValue(source.data.model)
  const changed = message => {
    setSaved(message || '')
    setTick(t => t + 1)
    if (message) onRuleChanged()
  }
  const requests = d.masked + d.observed
  const cost = costs.data?.rules.find(c => c.rule === rule.id)
  const costTotal = (costs.data?.rules || []).reduce((s, c) => s + c.ns, 0)
  const topShare = d.top.length && requests ? d.top[0].count / requests : 0
  const leaked = d.observed - d.covered
  const since = formatTime(d.since)
  return html`
    ${saved && html`<${Notice} tone="ok">${saved}<//>`}
    <p class="muted small">За срок хранения журнала, с ${since.time} ${since.date}.</p>
    <dl class="metrics">
      <${Tile} label="Находок в журнале" value=${formatCount(d.total)} note=${`в ${formatCount(d.flows)} обменах`}/>
      <${Tile} label="Замаскировано в запросах" value=${formatCount(d.masked)}/>
      <${Tile} label="Перехвачено другими" value=${formatCount(d.lost)}
        note=${requestMatches(d) ? `${share(d.lost, requestMatches(d))} всех совпадений в запросах` : ''}/>
      ${(d.observed > 0 || rule.action === 'observe') && html`<${Tile} label="Наблюдение" value=${formatCount(d.observed)} tone="info"
        note=${`ушло как есть: ${formatCount(leaked)}, скрыто другими: ${formatCount(d.covered)}`}/>`}
      <${Tile} label="Восстановлено в ответах" value=${formatCount(d.restored)}/>
      <${Tile} label="Разных значений" value=${formatCount(d.values)} note=${d.fingerprinted < requests ? `по ${formatCount(d.fingerprinted)} срабатываниям с отпечатком` : ''}/>
      <${Tile} label="Ложные" tone=${d.verdicts.false_positive ? 'danger' : ''} value=${d.verdicts.false_positive ? `${formatCount(d.verdicts.false_positive)} знач.` : '—'}
        note=${d.verdicts.false_positive ? `${share(d.verdicts.false_hits, requests)} срабатываний` : d.verdicts.confirmed ? `верных значений: ${formatCount(d.verdicts.confirmed)}` : 'отметьте значения ниже'}/>
      <${Tile} label="Время сканирования" value=${cost ? formatDuration(cost.ns / cost.scans) : '—'}
        note=${cost ? `на поле в среднем, ${share(cost.ns, costTotal)} общего времени правил` : 'правило ещё не запускалось в выборке'}/>
    </dl>
    ${topShare >= 0.5 && requests >= 10 && html`<${Notice} tone="warn">На одно значение приходится ${pct(topShare, 1)}% срабатываний. Если это тестовое или служебное значение, отметьте его ложным
      ${control ? ' или уберите кнопкой «Не маскировать»' : ''}.<//>`}
    ${d.lost > 0 && html`<div class="breakdowns"><${Breakdown} title="Уступает правилам" items=${d.lost_to} render=${ruleLink}/></div>`}
    ${d.total === 0 && d.lost === 0 && html`<${Notice}>За срок хранения журнала правило ничего не нашло.<//>`}
    ${d.total > 0 && html`
      <${DailyChart} days=${d.days}/>
      <div class="breakdowns">
        <${Breakdown} title="Эндпоинты" items=${d.endpoints}/>
        <${Breakdown} title="Типы значений" items=${d.types}/>
        <${Breakdown} title="Поля запроса" items=${d.paths} empty=${d.paths_kept ? 'Нет данных.' : 'Поля видны только с journal.store_originals: true.'}/>
        ${d.covered_by.length > 0 && html`<${Breakdown} title="Уже скрыто правилами" items=${d.covered_by} render=${k => html`<a href=${href(['rules', k])}>${k}</a>`}/>`}
      </div>
      <h2>Частые значения</h2>
      ${canPromote && d.verdicts.confirmed + d.verdicts.false_positive > 0 && html`<${VerdictExamples} key=${tick} rule=${rule.id} onSaved=${changed}/>`}
      <p class="muted small">Значения узнаются по отпечатку: ключевому хешу, ключ которого не покидает базу журнала.
        ${!d.examples_kept && ' Сами значения не показываются: журнал не хранит оригиналы.'}</p>
      ${!d.top.length ? html`<${Notice}>Нет значений с отпечатком: они появляются у новых срабатываний.<//>` : html`
      <div class="table-scroll"><table class="grid compact values">
        <thead><tr><th>Значение</th><th class="num">Срабатываний</th><th class="num">Доля</th><th class="num">Обменов</th><th>Последнее</th>${control && html`<th>Оценка</th>`}</tr></thead>
        <tbody>${d.top.map(v => html`<${ValueRow} key=${v.value} v=${v} rule=${rule} total=${requests} control=${control}
          canPromote=${canPromote} whole=${whole} version=${source.data?.version} canBan=${whole && v.example && !(source.data.model.banlist || []).includes(v.example)} onChanged=${changed}/>`)}</tbody>
      </table></div>`}`}`
}

export function RulePage({ id, tab, query, control, promote }) {
  const [moving, setMoving] = useState(false)
  const [movedTo, setMovedTo] = useState('')
  const [tick, setTick] = useState(0)
  const refreshRule = () => setTick(n => n + 1)
  const rules = useFetch('/api/v1/rules', tick)
  const rule = rules.data?.find(r => r.id === id) || { id, active: false }
  const [label, tone] = states[rule.action] || []
  const tabs = [['analytics', 'Аналитика'], ['hits', 'Срабатывания']]
  const current = tab === 'hits' ? 'hits' : 'analytics'
  return html`<section class="page rule-page">
    <a class="back" href="#/rules">← Все правила</a>
    <div class="editor-head"><div><h1>Правило <code>${id}</code></h1>
      <div class="card-sub">${rule.title && html`<span>${rule.title}</span>`}
        ${rule.active ? label && html`<span class=${'badge ' + tone}>${label}</span>` : rules.data && html`<span class="badge warn">Нет в каталоге</span>`}
        ${(rule.tags || []).map(t => html`<span class="tag">${t}</span>`)}</div></div>
      <span class="spacer"></span>
      ${rule.revision && html`<a class="btn" href=${href(['rules', id, 'versions', rule.revision])}>YAML</a>`}
      <a class="btn" href=${href(['rule-history'], { rule: id })}>История</a>
      ${control && rule.active && rule.file === consoleFile && html`<button class="btn" type="button" onClick=${() => setMoving(true)}>Перенести в файл…</button>`}
      ${control && rule.active && html`<a class="btn primary" href=${href(['rule-editor', id])}>Изменить</a>`}
    </div>
    ${moving && html`<${PromoteDialog} ids=${[id]} writable=${promote} onClose=${() => setMoving(false)}
      onMoved=${target => { setMoving(false); setMovedTo(target); refreshRule() }}/>`}
    ${movedTo && html`<${Notice} tone="ok">Правило перенесено в <code>${movedTo}</code>.<//>`}
    <nav class="tabs inner" aria-label="Разделы правила">${tabs.map(([k, l]) => html`<a href=${href(['rules', id, k === 'analytics' ? '' : k].filter(Boolean))} aria-current=${current === k ? 'page' : null}>${l}</a>`)}</nav>
    ${current === 'hits' ? html`<div class="pane list-pane"><${RuleHits} rule=${id} query=${new URLSearchParams({ rule: id })}/></div>`
      : rules.data ? html`<${Analytics} rule=${rule} control=${control} onRuleChanged=${() => { setMovedTo(''); refreshRule() }}/>` : html`<${Loading}/>`}
  </section>`
}

// --- Report over all rules ------------------------------------------------------

function Section({ title, hint, rows, children, empty }) {
  return html`<section class="report-section"><h2>${title} <span class="count">${formatCount(rows)}</span></h2>
    ${hint && html`<p class="muted small">${hint}</p>`}
    ${rows ? children : html`<p class="muted small">${empty || 'Нет.'}</p>`}</section>`
}

// estimate scales sampled scans to all calls: the first call and then one in
// rate are timed, so the timed share is known exactly.
export function estimate(c, costs) {
  const calls = c.mode === 'observe' ? costs.observe_calls : costs.calls
  const timed = calls > 0 ? Math.floor((calls - 1) / costs.sample_rate) + 1 : 0
  return timed ? Math.round(c.scans * calls / timed) : 0
}

const ruleLink = id => html`<a class="mono" href=${href(['rules', id])}>${id}</a>`

function LostRules({ title, hint, rows }) {
  return html`<${Section} title=${title} hint=${hint} rows=${rows.length}>
    <table class="grid compact"><thead><tr><th>Правило</th><th class="num">Перехвачено</th><th class="num">Доля</th><th>Чаще всего уступает</th></tr></thead>
      <tbody>${rows.map(s => html`<tr key=${s.rule}><td>${ruleLink(s.rule)}</td><td class="num">${formatCount(s.lost)}</td>
        <td class="num">${share(s.lost, requestMatches(s))}</td><td>${ruleLink(s.top_by)}</td></tr>`)}</tbody></table>
  <//>`
}

export function RuleReport() {
  const report = useFetch('/api/v1/rule-report')
  const catalog = useFetch('/api/v1/rules')
  if (report.error || catalog.error) return html`<section class="page"><${Notice} tone="danger">${report.error || catalog.error}<//></section>`
  if (!report.data || !catalog.data) return html`<section class="page"><${Loading}/></section>`
  const rules = Object.fromEntries(catalog.data.filter(r => r.active).map(r => [r.id, r]))
  const stats = report.data.rules.filter(s => rules[s.rule])
  const requests = s => s.masked + s.observed
  const falsy = stats.filter(s => s.false_values > 0).sort((a, b) => b.false_hits - a.false_hits)
  const noisy = stats.filter(s => requests(s) >= 10 && s.top_value / requests(s) >= 0.5).sort((a, b) => b.top_value / requests(b) - a.top_value / requests(a))
  const ready = stats.filter(s => rules[s.rule].action === 'observe' && s.observed > s.covered && !s.false_values).sort((a, b) => (b.observed - b.covered) - (a.observed - a.covered))
  const redundant = stats.filter(s => rules[s.rule].action === 'observe' && s.observed > 0 && s.covered === s.observed)
  const losing = stats.filter(s => rules[s.rule].action === 'enforce' && s.lost > 0).sort((a, b) => b.lost - a.lost)
  const fully = losing.filter(s => s.masked === 0)
  const often = losing.filter(s => 2 * s.lost >= requestMatches(s))
  const fired = new Set(stats.map(s => s.rule))
  const silent = Object.values(rules).filter(r => r.action !== 'disabled' && !fired.has(r.id)).map(r => r.id).sort()
  const costs = report.data.costs
  const costTotal = (costs?.rules || []).reduce((s, c) => s + c.ns, 0)
  const expensive = [...(costs?.rules || [])].sort((a, b) => b.ns - a.ns).slice(0, 10)
  const since = costs && formatTime(costs.since)
  return html`<section class="page report-page">
    <a class="back" href="#/rules">← Все правила</a>
    <h1>Анализ правил</h1>
    <p class="muted">По журналу за срок хранения: ${formatCount(report.data.flows)} обменов. Правило открывается со своей аналитикой.</p>
    <dl class="metrics">
      <${Tile} label="Сработало правил" value=${formatCount(stats.length)} note=${`из ${formatCount(Object.values(rules).filter(r => r.action !== 'disabled').length)} включённых и в наблюдении`}/>
      <${Tile} label="С ложными значениями" value=${formatCount(falsy.length)} tone=${falsy.length ? 'danger' : ''}/>
      <${Tile} label="Шумных" value=${formatCount(noisy.length)} tone=${noisy.length ? 'warn' : ''}/>
      <${Tile} label="Готовы к включению" value=${formatCount(ready.length)} tone=${ready.length ? 'info' : ''}/>
    </dl>
    <${Section} title="Ложные срабатывания" rows=${falsy.length} hint="Правила, у которых есть значения, отмеченные как ложные. Их стоит добавить в banlist или поправить шаблон."
      empty="Ложных значений не отмечено. Отмечайте их на странице правила.">
      <table class="grid compact"><thead><tr><th>Правило</th><th class="num">Ложных значений</th><th class="num">Их срабатываний</th><th class="num">Доля</th></tr></thead>
        <tbody>${falsy.map(s => html`<tr><td>${ruleLink(s.rule)}</td><td class="num">${formatCount(s.false_values)}</td>
          <td class="num">${formatCount(s.false_hits)}</td><td class="num">${share(s.false_hits, requests(s))}</td></tr>`)}</tbody></table>
    <//>
    <${Section} title="Шумные" rows=${noisy.length} hint="Половина и больше срабатываний приходится на одно значение. Часто это тестовый ключ или служебный адрес.">
      <table class="grid compact"><thead><tr><th>Правило</th><th class="num">Срабатываний</th><th class="num">Разных значений</th><th class="num">Самое частое</th></tr></thead>
        <tbody>${noisy.map(s => html`<tr><td>${ruleLink(s.rule)}</td><td class="num">${formatCount(requests(s))}</td>
          <td class="num">${formatCount(s.values)}</td><td class="num">${share(s.top_value, requests(s))}</td></tr>`)}</tbody></table>
    <//>
    <${Section} title="Готовы к включению" rows=${ready.length} hint="Правила в наблюдении, которые находят значения, не скрытые другими правилами, и без ложных отметок. Включив их, вы начнёте маскировать эти значения.">
      <table class="grid compact"><thead><tr><th>Правило</th><th class="num">Ушло как есть</th><th class="num">Скрыто другими</th><th class="num">Разных значений</th></tr></thead>
        <tbody>${ready.map(s => html`<tr><td>${ruleLink(s.rule)}</td><td class="num">${formatCount(s.observed - s.covered)}</td>
          <td class="num">${formatCount(s.covered)}</td><td class="num">${formatCount(s.values)}</td></tr>`)}</tbody></table>
    <//>
    <${Section} title="Дублируют другие правила" rows=${redundant.length} hint="Правила в наблюдении, все находки которых уже скрыты другими правилами: включение ничего не добавит.">
      <table class="grid compact"><thead><tr><th>Правило</th><th class="num">Срабатываний</th></tr></thead>
        <tbody>${redundant.map(s => html`<tr><td>${ruleLink(s.rule)}</td><td class="num">${formatCount(s.observed)}</td></tr>`)}</tbody></table>
    <//>
    <${LostRules} title="Полностью перекрыты" rows=${fully}
      hint="Правило срабатывает, но все совпадения при маскировании забирают другие правила. Это кандидат на удаление или переработку."/>
    <${LostRules} title="Часто уступают" rows=${often}
      hint="Другие правила перехватили не меньше половины всех совпадений правила в запросах."/>
    <${Section} title="Молчащие" rows=${silent.length} hint=${report.data.flows < 50 ? 'В журнале мало обменов, чтобы делать выводы.' : 'Включены или в наблюдении, но за срок хранения ни разу не сработали.'}>
      <details><summary class="muted small">Показать</summary><p class="chip-list">${silent.map(id => html`<a class="tag mono" href=${href(['rules', id])}>${id}</a>`)}</p></details>
    <//>
    <${Section} title="Самые затратные" rows=${expensive.length}
      hint=${costs && `Время сканирования с загрузки каталога (${since.time} ${since.date}), по выборке: замеряется один вызов из ${costs.sample_rate}.`}
      empty="Нет замеров: каталог ещё не обрабатывал запросы.">
      <table class="grid compact"><thead><tr><th>Правило</th><th>Режим</th><th class="num">На поле</th><th class="num">Доля времени</th><th class="num">Сканирований</th></tr></thead>
        <tbody>${expensive.map(c => html`<tr><td>${ruleLink(c.rule)}</td><td>${c.mode === 'observe' ? 'наблюдение' : 'маскирует'}</td>
          <td class="num">${formatDuration(c.ns / c.scans)}</td><td class="num">${share(c.ns, costTotal)}</td><td class="num">≈${formatCount(estimate(c, costs))}</td></tr>`)}</tbody></table>
    <//>
  </section>`
}
