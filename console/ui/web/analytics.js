// Rule analytics: what one rule finds over the journal window, and a report
// over all rules that points at the ones worth a look.
import { useState } from './vendor/preact-htm.js'
import { html, href, useApi, useMutation, can, formatCount, formatDuration, formatTime, actionLabels, actionTitles, maskLabels, maskTitles, sentence, plural,
  ErrorNotice, Notice, Loading } from './lib.js'
import { QuickException } from './exceptions.js'
import { RuleHits, TierBadge, RuleControls } from './rules.js'
import { playgroundLink } from './health.js'

const pct = (n, d) => d > 0 ? Math.round(n / d * 100) : 0
const share = (n, d) => d > 0 ? `${pct(n, d)}%` : '—'
const requestMatches = s => s.masked + s.observed + s.lost

const ruleLink = id => html`<a class="mono" href=${href(['rules', id])}>${id}</a>`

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

function ValueRow({ v, rule, total, control, onChanged, onExclude }) {
  const m = useMutation()
  const mark = verdict => m.run('verdicts.set', { verdict: { rule: rule.id, fingerprint: v.fingerprint, verdict: v.verdict === verdict ? '' : verdict, flow_id: v.example_flow || v.last_flow, hit_id: v.example_hit || v.last_hit } }, { rule: rule.id })
    .then(() => onChanged(), () => {})
  const t = formatTime(v.last_seen)
  const [label, tone] = verdictLabels[v.verdict] || []
  return html`<tr>
    <td class="value-cell">${v.example ? html`<code title=${'Отпечаток ' + v.fingerprint}>${v.example}</code>` : html`<code class="muted" title="Значение не хранится: journal.store_originals выключен">#${v.fingerprint.slice(0, 8)}</code>`}
      ${label && html` <span class=${'badge ' + tone}>${label}</span>`}</td>
    <td class="num">${formatCount(v.count)}</td>
    <td class="num muted">${share(v.count, total)}</td>
    <td class="num">${formatCount(v.flows)}</td>
    <td><a href=${href(['flows', v.last_flow, 'findings', v.last_hit])}>${t.time}</a> <span class="muted small">${t.date}</span></td>
    ${control && html`<td class="value-actions">
      <button type="button" class=${'btn small' + (v.verdict === 'false_positive' ? ' pressed' : '')} disabled=${m.busy} aria-pressed=${v.verdict === 'false_positive'} onClick=${() => mark('false_positive')}
        title="Это не секрет и не персональные данные">Ложное</button>
      <button type="button" class=${'btn small' + (v.verdict === 'confirmed' ? ' pressed' : '')} disabled=${m.busy} aria-pressed=${v.verdict === 'confirmed'} onClick=${() => mark('confirmed')}
        title="Правило нашло то, что нужно">Верное</button>
      ${v.example && can('exceptions.save') && html`<button type="button" class="btn small" onClick=${() => onExclude(v)}>Исключить</button>`}
      ${v.example && can('rules.playground') && html`<a class="btn small" href=${playgroundLink(v.example, [rule.id])}>В «Проверке»</a>`}
      ${m.error && html`<span class="small danger-text">${m.error.message}</span>`}
    </td>`}
  </tr>`
}

// --- Rule page ----------------------------------------------------------------

function Tile({ label, value, note, tone }) {
  return html`<div class=${tone ? 'tone-' + tone : ''}><dt>${label}</dt><dd>${value}</dd>${note && html`<small class="muted">${note}</small>`}</div>`
}

function Analytics({ rule }) {
  const [tick, setTick] = useState(0)
  const [excluding, setExcluding] = useState(null)
  const a = useApi('analytics.rule', { rule: rule.id, top: 20 }, tick)
  const costs = useApi('analytics.costs')
  const control = can('verdicts.set')
  if (a.error) return html`<${ErrorNotice} error=${a.problem || a.error}/>`
  if (!a.data) return html`<${Loading}/>`
  const d = a.data
  const requests = d.masked + d.observed
  const cost = costs.data?.rules?.find(c => c.rule === rule.id)
  const costTotal = (costs.data?.rules || []).reduce((s, c) => s + c.ns, 0)
  const topShare = d.top.length && requests ? d.top[0].count / requests : 0
  const leaked = d.observed - d.covered
  const since = formatTime(d.since)
  return html`
    ${excluding && html`<${QuickException} hit=${{ original: excluding.example, rule_id: rule.id }} onClose=${() => setExcluding(null)}/>`}
    <p class="muted small">${sentence(`За срок хранения журнала, с ${since.time} ${since.date}`)}</p>
    <dl class="metrics">
      <${Tile} label="Находок в журнале" value=${formatCount(d.total)} note=${`в ${formatCount(d.flows)} ${plural(d.flows, 'обмене', 'обменах', 'обменах')}`}/>
      <${Tile} label="Замаскировано в запросах" value=${formatCount(d.masked)}/>
      <${Tile} label="Перехвачено другими" value=${formatCount(d.lost)}
        note=${requestMatches(d) ? `${share(d.lost, requestMatches(d))} всех совпадений в запросах` : ''}/>
      ${(d.observed > 0 || rule.effective_action === 'observe') && html`<${Tile} label="Наблюдение" value=${formatCount(d.observed)} tone="info"
        note=${`ушло как есть: ${formatCount(leaked)}, скрыто другими: ${formatCount(d.covered)}`}/>`}
      <${Tile} label="Восстановлено в ответах" value=${formatCount(d.restored)}/>
      <${Tile} label="Разных значений" value=${formatCount(d.values)} note=${d.fingerprinted < requests ? `по ${formatCount(d.fingerprinted)} срабатываниям с отпечатком` : ''}/>
      <${Tile} label="Ложные" tone=${d.verdicts.false_positive ? 'danger' : ''} value=${d.verdicts.false_positive ? `${formatCount(d.verdicts.false_positive)} знач.` : '—'}
        note=${d.verdicts.false_positive ? `${share(d.verdicts.false_hits, requests)} срабатываний` : d.verdicts.confirmed ? `верных значений: ${formatCount(d.verdicts.confirmed)}` : 'отметьте значения ниже'}/>
      <${Tile} label="Время сканирования" value=${cost?.scans ? formatDuration(cost.ns / cost.scans) : '—'}
        note=${cost ? `на поле в среднем, ${share(cost.ns, costTotal)} общего времени правил` : 'правило ещё не запускалось в выборке'}/>
    </dl>
    ${topShare >= 0.5 && requests >= 10 && html`<${Notice} tone="warn">На одно значение приходится ${pct(topShare, 1)}% срабатываний. Если это тестовое или служебное значение, отметьте его ложным или добавьте в исключения.<//>`}
    ${d.lost > 0 && html`<div class="breakdowns"><${Breakdown} title="Уступает правилам" items=${d.lost_to} render=${ruleLink}/></div>`}
    ${d.total === 0 && d.lost === 0 && html`<${Notice}>За срок хранения журнала правило ничего не нашло.<//>`}
    ${d.total > 0 && html`
      <${DailyChart} days=${d.days}/>
      <div class="breakdowns">
        <${Breakdown} title="Эндпоинты" items=${d.endpoints}/>
        <${Breakdown} title="Типы значений" items=${d.types}/>
        <${Breakdown} title="Поля запроса" items=${d.paths} empty=${d.paths_kept ? 'Нет данных.' : 'Поля видны только с journal.store_originals: true.'}/>
        ${d.covered_by.length > 0 && html`<${Breakdown} title="Уже скрыто правилами" items=${d.covered_by} render=${ruleLink}/>`}
      </div>
      <h2>Частые значения</h2>
      <p class="muted small">Значения узнаются по отпечатку: ключевому хешу, ключ которого не покидает базу журнала.
        ${!d.examples_kept && ' Сами значения не показываются: журнал не хранит оригиналы.'}</p>
      ${!d.top.length ? html`<${Notice}>Нет значений с отпечатком: они появляются у новых срабатываний.<//>` : html`
      <div class="table-scroll"><table class="grid compact values static">
        <thead><tr><th>Значение</th><th class="num">Срабатываний</th><th class="num">Доля</th><th class="num">Обменов</th><th>Последнее</th>${control && html`<th>Оценка</th>`}</tr></thead>
        <tbody>${d.top.map(v => html`<${ValueRow} key=${v.fingerprint} v=${v} rule=${rule} total=${requests} control=${control} onExclude=${setExcluding} onChanged=${() => setTick(t => t + 1)}/>`)}</tbody>
      </table></div>`}`}`
}

// Definition shows how a rule detects and masks: its pattern or lexicon,
// the datasets and wordlists it references, its mask spec and examples.
function Definition({ d }) {
  const r = d.rule
  return html`<section class="rule-definition" aria-label="Устройство правила">
    <div class="definition-grid">
      <section class="def-card"><h2>Детектор</h2>
        ${d.lexicon ? html`<p><span class="field-label">Словарь (lexicon)</span> <code>${d.lexicon}</code></p>
            <p class="muted small">Все формы набора без учёта регистра, самое длинное слева, в пределах границы.</p>`
          : d.pattern ? html`<span class="field-label">Шаблон RE2</span><pre class="code small pattern">${d.pattern}</pre>` : html`<p class="muted small">Правило собрано из полей (field / structure).</p>`}
        <dl class="def-list">
          ${d.flags?.length > 0 && html`<dt>Флаги</dt><dd>${d.flags.map(f => html`<code>${f}</code> `)}</dd>`}
          ${d.boundary && html`<dt>Граница</dt><dd><code>${d.boundary}</code></dd>`}
          ${d.keywords?.length > 0 && html`<dt>Ключевые слова</dt><dd>${d.keywords.map(k => html`<span class="tag">${k}</span>`)}</dd>`}
          ${d.checks?.length > 0 && html`<dt>Проверки</dt><dd>${d.checks.map(c => html`<code>${c}</code> `)}</dd>`}
          <dt>Уровень</dt><dd>${r.tier ? html`<${TierBadge} tier=${r.tier}/>` : html`<span class="muted">выводится из формы правила</span>`} · приоритет ${r.priority}</dd>
        </dl>
      </section>
      <section class="def-card"><h2>Маскирование</h2>
        <p><span class=${'badge mask-' + r.mask_mode} title=${maskTitles[r.mask_mode]}>${maskLabels[r.mask_mode] || r.mask_mode}</span>
          ${r.mask_mode !== r.default_mask_mode && html` <span class="muted small">в каталоге: ${maskLabels[r.default_mask_mode]}</span>`}</p>
        <p class="muted small">${maskTitles[r.mask_mode]}.</p>
        <dl class="def-list"><dt>Доступно</dt><dd>${(r.mask_modes || []).map(m => maskLabels[m]).join(' · ')}</dd>
          <dt>Псевдонимы</dt><dd>${r.alias_capable ? 'есть источник (пул или генератор)' : html`<span class="muted">нет источника: Alias недоступен</span>`}</dd></dl>
        ${d.mask && html`<span class="field-label">mask</span><pre class="code small">${JSON.stringify(d.mask, null, 1).replace(/\n\s*/g, ' ')}</pre>`}
      </section>
      ${(d.datasets.length > 0 || d.wordlists.length > 0) && html`<section class="def-card wide"><h2>Наборы данных и словари</h2>
        ${d.datasets.map(ds => html`<div class="dataset" key=${ds.name + ds.use}>
          <p><code>${ds.name}</code> <span class="tag">${{ lexicon: 'ищет по нему', pool: 'пул псевдонимов', source: 'формы значения' }[ds.use] || ds.use}</span>
            <span class="muted small">${formatCount(ds.entries)} ${plural(ds.entries, 'запись', 'записи', 'записей')} · ${formatCount(ds.arity)} ${plural(ds.arity, 'форма', 'формы', 'форм')}</span></p>
          ${ds.preview.length > 0 && html`<div class="table-scroll"><table class="grid compact static dataset-preview"><tbody>
            ${ds.preview.map((row, i) => html`<tr key=${i}>${row.map(f => html`<td>${f}</td>`)}</tr>`)}</tbody></table></div>
            ${ds.entries > ds.preview.length && html`<p class="muted small">Показаны первые ${formatCount(ds.preview.length)}.</p>`}`}
        </div>`)}
        ${d.wordlists.map(w => html`<div class="dataset" key=${w.name}>
          <p><code>$${w.name}</code> <span class="tag">${w.use.join(', ')}</span> <span class="muted small">${formatCount(w.words)} ${plural(w.words, 'слово', 'слова', 'слов')}</span></p>
          <p class="chip-list">${w.preview.map(x => html`<span class="tag mono">${x}</span>`)}${w.words > w.preview.length && html`<span class="muted small">…</span>`}</p>
        </div>`)}
      </section>`}
      <section class="def-card wide"><h2>Примеры</h2>
        ${!d.examples.match.length && !d.examples.skip.length ? html`<p class="muted small">У правила нет примеров.</p>` : html`<div class="examples-grid">
          ${[['match', 'Должно сработать (Match)'], ['skip', 'Должно пропустить (Skip)']].map(([k, label]) => html`<div class="examples-col"><h3>${label}</h3>
            <ul class="example-list">${d.examples[k].map((x, i) => html`<li key=${i}><code>${x}</code>
              ${can('rules.playground') && html` <a class="link small" href=${playgroundLink(x, [r.id])}>В «Проверке»</a>`}</li>`)}</ul></div>`)}</div>`}
      </section>
    </div>
    ${d.yaml && html`<details class="compiled"><summary class="muted small">YAML правила в текущей политике</summary><pre class="code small">${d.yaml}</pre></details>`}
  </section>`
}

export function RulePage({ id, tab }) {
  const [tick, setTick] = useState(0)
  // Journal links may name a rule the catalog no longer has: ask for its
  // detail only when the catalog knows it.
  const catalog = useApi('rules.catalog', {}, tick)
  const listed = catalog.data?.rules?.find(r => r.id === id)
  const detail = useApi(listed ? 'rules.detail' : null, { rule: id }, tick)
  const m = useMutation()
  const d = detail.data
  const rule = d?.rule || listed || { id }
  const known = !!listed
  const tabs = [['analytics', 'Аналитика'], ['hits', 'Срабатывания']]
  const current = tab === 'hits' ? 'hits' : 'analytics'
  const tags = (rule.tags || []).filter(t => !(rule.entity_types || []).includes(t))
  const change = async (op, body) => { try { await m.run(op, body); setTick(t => t + 1) } catch { /* shown */ } }
  const reset = async r => {
    try {
      if (r.override) await m.run('rules.action', { rules: [r.id], action: '' })
      if (r.mask_override) await m.run('rules.mask', { rules: [r.id], mask_mode: '' })
      setTick(t => t + 1)
    } catch { /* shown */ }
  }
  const sample = d?.examples?.match?.[0] || ''
  return html`<section class="page wide rule-page">
    <a class="back" href="#/rules">← Все правила</a>
    <header class="page-head"><div><h1>${rule.title || id}${rule.title && html` <code class="muted small">${id}</code>`}</h1>
      <div class="card-sub">
        ${known ? html`<span class=${'badge act-' + rule.effective_action}>${actionLabels[rule.effective_action] || actionTitles[rule.effective_action]}</span>` : catalog.data && html`<span class="badge warn">Нет в каталоге</span>`}
        <${TierBadge} tier=${rule.tier}/>
        ${rule.custom ? html`<span class="badge accent">Custom</span>` : rule.ruleset_id && html`<span class="tag mono" title="Набор правил">${rule.ruleset_id}</span>`}
        ${d?.group && html`<a class="tag" href=${href(['rules'], { group: d.group.id })} title="Группа">${d.group.title || d.group.id}</a>`}
      </div>
      ${(rule.entity_types || []).length > 0 && html`<p class="label-row small"><span class="muted">Типы сущностей:</span> ${rule.entity_types.map(t => html`<span class="tag mono entity">${t}</span>`)}</p>`}
      ${tags.length > 0 && html`<p class="label-row small"><span class="muted">Теги:</span> ${tags.map(t => html`<span class="tag">#${t}</span>`)}</p>`}
      ${rule.description && html`<p class="muted small">${rule.description}</p>`}</div>
      <span class="spacer"></span>
      ${can('rules.playground') && html`<a class="btn" href=${playgroundLink(sample, [id])}>Открыть в «Проверке»</a>`}
      ${rule.custom && can('builder.save') && html`<a class="btn primary" href=${href(['rules', 'builder'], { id })}>Редактировать в конструкторе</a>`}
    </header>
    ${d && html`<div class="rule-page-controls">
      <${RuleControls} r=${rule} control=${can('rules.action')} busy=${m.busy} onAction=${(r, action) => change('rules.action', { rules: [r.id], action })}
        onMask=${(r, mask_mode) => change('rules.mask', { rules: [r.id], mask_mode })} onReset=${reset}/>
      ${rule.override && html`<span class="r-custom-tag" title="Действие переопределено вручную">действие: своё (${actionLabels[rule.override] || rule.override})</span>`}
      ${rule.mask_override && html`<span class="r-custom-tag" title="Способ замены переопределён вручную">замена: своя (${maskLabels[rule.mask_override] || rule.mask_override})</span>`}
    </div>`}
    <${ErrorNotice} error=${m.error}/>
    <${ErrorNotice} error=${catalog.problem || catalog.error || detail.problem || detail.error}/>
    ${d && html`<${Definition} d=${d}/>`}
    <nav class="tabs inner" aria-label="Разделы правила">${tabs.map(([k, l]) => html`<a href=${href(['rules', id, k === 'analytics' ? '' : k].filter(Boolean))} aria-current=${current === k ? 'page' : null}>${l}</a>`)}</nav>
    ${current === 'hits' ? html`<div class="pane list-pane"><${RuleHits} rule=${id} query=${new URLSearchParams({ rule: id })}/></div>`
      : catalog.data || catalog.error ? html`<${Analytics} rule=${rule}/>` : html`<${Loading}/>`}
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


function LostRules({ title, hint, rows }) {
  return html`<${Section} title=${title} hint=${hint} rows=${rows.length}>
    <table class="grid compact"><thead><tr><th>Правило</th><th class="num">Перехвачено</th><th class="num">Доля</th><th>Чаще всего уступает</th></tr></thead>
      <tbody>${rows.map(s => html`<tr key=${s.rule}><td>${ruleLink(s.rule)}</td><td class="num">${formatCount(s.lost)}</td>
        <td class="num">${share(s.lost, requestMatches(s))}</td><td>${ruleLink(s.top_by)}</td></tr>`)}</tbody></table>
  <//>`
}

export function RuleReport() {
  const report = useApi('analytics.report')
  const catalog = useApi('rules.catalog')
  if (report.error || catalog.error) return html`<section class="page"><${ErrorNotice} error=${report.problem || catalog.problem || report.error || catalog.error}/></section>`
  if (!report.data || !catalog.data) return html`<section class="page"><${Loading}/></section>`
  const rules = Object.fromEntries(catalog.data.rules.map(r => [r.id, { ...r, action: r.effective_action }]))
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
    <a class="back" href="#/rules?view=health">← Диагностика правил</a>
    <h1>Анализ правил по журналу</h1>
    <p class="muted">По журналу за срок хранения: ${formatCount(report.data.flows)} ${plural(report.data.flows, 'обмен', 'обмена', 'обменов')}. Правило открывается со своей аналитикой.</p>
    <dl class="metrics">
      <${Tile} label="Сработало правил" value=${formatCount(stats.length)} note=${`из ${formatCount(Object.values(rules).filter(r => r.action !== 'disabled').length)} включённых и в наблюдении`}/>
      <${Tile} label="С ложными значениями" value=${formatCount(falsy.length)} tone=${falsy.length ? 'danger' : ''}/>
      <${Tile} label="Шумных" value=${formatCount(noisy.length)} tone=${noisy.length ? 'warn' : ''}/>
      <${Tile} label="Готовы к включению" value=${formatCount(ready.length)} tone=${ready.length ? 'info' : ''}/>
    </dl>
    <${Section} title="Ложные срабатывания" rows=${falsy.length} hint="Правила, у которых есть значения, отмеченные как ложные. Их стоит добавить в исключения или поправить правило в конструкторе."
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
