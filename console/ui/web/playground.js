// #/playground — a sample run through the current catalog: every finding
// with the replacement from the selected mask mode or current policy,
// the text the provider would receive and the text restored from
// it, plus the rules named in ?rules= run alone to show where the catalog
// shadows or merges them. Opened from Health, rule pages and the catalog
// with the whole probe or example text in ?sample=.
import { useEffect, useState } from './vendor/preact-htm.js'
import { html, href, apiMutate, useApi, useDebounced, can, Chips, ErrorNotice, Notice, Loading, Segmented, byteSlices, formatCount, maskLabels, maskModes, maskTitles, modeLabel,
  uniqueOpts, plural } from './lib.js'

const maskOptions = [
  ['', 'По каталогу', '', 'Текущий режим шлюза и настройки правил'],
  ...maskModes.map(mode => [mode, maskLabels[mode], { token: 'mask', alias: 'mask-alias', redact: 'redact' }[mode], maskTitles[mode]]),
]

// Highlighted marks findings (UTF-8 byte spans) in a sample.
export function Highlighted({ text, spans, tone }) {
  if (!text) return html`<p class="muted small">Введите текст в поле выше, чтобы увидеть совпадения.</p>`
  return html`<pre class="code playground-text">${byteSlices(text, spans).map((s, i) => s.mark
    ? html`<mark key=${i} class=${'hit ' + (s.tone || tone)} title=${[s.rule_id, s.entity_type, s.mask].filter(Boolean).join(' · ')}>${s.text}</mark>` : s.text)}</pre>`
}

// conflictText describes how the catalog treats an inspected rule's finding.
export function conflictText(c) {
  switch (c.kind) {
    case 'shadowed': return `Значение забирает правило ${c.by_rule}`
    case 'type_mismatch': return `Другой тип сущности у правила ${c.by_rule}`
    case 'merged': return c.by_rule ? `Объединено с правилом ${c.by_rule}` : 'Каталог маскирует другой фрагмент'
  }
  return `${c.kind}: ${c.by_rule}`
}

// conflictDetail translates the engine's detail of a playground conflict.
export function conflictDetail(d) {
  if (!d) return ''
  let m = d.match(/^(\S+) wins this span$/)
  if (m) return `${m[1]} побеждает на этом фрагменте`
  m = d.match(/^the catalog masks (\d+)\.\.(\d+) instead of (\d+)\.\.(\d+)$/)
  if (m) return `каталог маскирует байты ${m[1]}–${m[2]} вместо ${m[3]}–${m[4]}`
  m = d.match(/^(\S+) finds (\S+), (\S+) finds (\S+)$/)
  if (m) return `${m[1]} находит ${m[2]}, а ${m[3]} — ${m[4]}`
  return d
}

const MaskBadge = ({ mode }) => mode ? html`<span class=${'badge mask-' + mode} title=${maskTitles[mode]}>${maskLabels[mode] || mode}</span>` : html`<span class="muted">—</span>`

function Findings({ findings, inspected }) {
  if (!findings.length) return html`<p class="muted small">Каталог ничего не нашёл в этом тексте.</p>`
  return html`<div class="table-scroll"><table class="grid compact static playground-findings">
    <thead><tr><th>Правило</th><th>Тип</th><th>Найдено</th><th>Маскирование</th><th>Замена</th><th></th></tr></thead>
    <tbody>${findings.map((f, i) => html`<tr key=${i} class=${inspected.includes(f.rule_id) ? 'inspected' : ''}>
      <td><a class="mono" href=${href(['rules', f.rule_id])}>${f.rule_id}</a></td><td class="mono small">${f.entity_type}</td>
      <td><code>${f.text}</code></td><td>${f.observed ? html`<span class="badge info">observe</span>` : html`<${MaskBadge} mode=${f.mask_mode}/>`}</td>
      <td>${f.mask ? html`<span class=${'ph' + (f.mask_mode === 'alias' ? ' alias' : '')}>${f.mask}</span>` : html`<span class="muted">—</span>`}</td>
      <td class="small muted">${f.covered_by ? `уже скрыто правилом ${f.covered_by}` : f.observed ? 'только журнал' : ''}</td>
    </tr>`)}</tbody></table></div>`
}

function RoundTrip({ sample, data }) {
  const masked = data.findings.filter(f => !f.observed && f.mask)
  const redacted = masked.some(f => f.mask_mode === 'redact')
  const restored = data.round_trip && data.restored === sample
  let verdict
  if (data.mode === 'observe') verdict = html`<span class="badge info">Observe: текст уходит без изменений</span>`
  else if (!data.round_trip) verdict = html`<span class="badge danger">Обмен не выполнен</span>`
  else if (restored) verdict = html`<span class="badge ok">✓ Ответ восстанавливается полностью</span>`
  else if (redacted || data.mode === 'redact') verdict = html`<span class="badge warn">Redact не восстанавливается: вымаранные значения не вернутся</span>`
  else verdict = html`<span class="badge danger">Восстановленный текст отличается от исходного</span>`
  return html`<div class="round-trip">
    <section><h3>Что получит провайдер <span class="muted small">· ${formatCount(masked.length)} ${plural(masked.length, 'замена', 'замены', 'замен')}</span></h3>
      <pre class="code playground-text masked-output">${data.masked || sample}</pre></section>
    <section><h3>Что вернётся клиенту ${verdict}</h3>
      <p class="muted small">В симуляции провайдер возвращает тот же текст. Шлюз восстанавливает маркеры и псевдонимы.</p>
      <pre class="code playground-text restored-output">${data.restored}</pre></section>
  </div>`
}

function Inspected({ sample, rule, catalog }) {
  const own = catalog.filter(f => f.rule_id === rule.rule_id)
  const observed = own.length > 0 && own.every(f => f.observed)
  const covered = [...new Set(own.map(f => f.covered_by).filter(Boolean))]
  return html`<article class="inspected-rule" data-rule=${rule.rule_id}>
    <header><h3><a class="mono" href=${href(['rules', rule.rule_id])}>${rule.rule_id}</a></h3>
      ${!rule.known && html`<span class="badge warn">Нет в каталоге</span>`}
      ${rule.known && html`<span class="muted small">Отдельно от каталога: ${formatCount(rule.findings.length)} ${plural(rule.findings.length, 'совпадение', 'совпадения', 'совпадений')}</span>`}</header>
    ${rule.known && html`<${Highlighted} text=${sample} spans=${rule.findings} tone="mine"/>`}
    <ul class="callouts">
      ${rule.conflicts.map((c, i) => html`<li key=${i} class=${c.kind === 'merged' ? 'info' : 'warn'}><strong>${conflictText(c)}</strong>
        ${c.detail && html`<span class="muted small"> — ${conflictDetail(c.detail)}</span>`}</li>`)}
      ${observed && html`<li class="info"><strong>Правило в наблюдении: значение не маскирует</strong>${covered.length > 0 && html`<span class="muted small"> — уже скрыто правилом ${covered.join(', ')}</span>`}</li>`}
      ${rule.known && rule.findings.length > 0 && !rule.conflicts.length && !observed && html`<li class="ok"><strong>✓ Правило побеждает в каталоге</strong></li>`}
      ${rule.known && sample && !rule.findings.length && html`<li class="info">Правило само ничего не находит в этом тексте.</li>`}
    </ul>
  </article>`
}

export function Playground({ query }) {
  const [sample, setSample] = useState(query.get('sample') || '')
  const [rules, setRules] = useState(() => (query.get('rules') || '').split(',').map(s => s.trim()).filter(Boolean).slice(0, 4))
  const [ctx, setCtx] = useState({ endpoint_id: query.get('endpoint') || '', path: query.get('path') || '', key: '' })
  const [maskMode, setMaskMode] = useState('')
  const [state, setState] = useState({})
  const meta = useApi(can('builder.meta') ? 'builder.meta' : null)
  const catalog = useApi('rules.catalog')
  const payload = JSON.stringify({ sample, rules, ...ctx, mask_mode: maskMode })
  const debounced = useDebounced(payload, 250)
  useEffect(() => {
    if (!can('rules.playground')) return
    let active = true
    apiMutate('rules.playground', JSON.parse(debounced)).then(data => active && setState({ payload: debounced, data }),
      error => active && setState({ payload: debounced, error }))
    return () => { active = false }
  }, [debounced])
  const { data: d, error } = state.payload === payload ? state : {}
  const endpoints = uniqueOpts(meta.data?.endpoints)
  const ruleIDs = (catalog.data?.rules || []).map(r => r.id)
  const spans = (d?.findings || []).map(f => ({ ...f, tone: f.observed ? 'observed' : rules.includes(f.rule_id) ? 'mine' : 'other' }))
  const first = rules[0]
  return html`<section class="page wide playground-page">
    <a class="back" href=${first ? href(['rules', first]) : '#/rules?tab=health'}>← ${first ? 'Правило ' + first : 'Здоровье правил'}</a>
    <header class="page-head"><div><h1>Playground каталога</h1>
      <p class="muted">Проверьте, как текущий каталог маскирует текст и что восстанавливается в ответе.</p></div>
      <span class="spacer"></span>
      ${d && !maskMode && html`<span class="chip" title="Режим шлюза">Режим шлюза: ${modeLabel(d.mode)}</span>`}
      ${can('builder.save') && html`<a class="btn" href=${href(['rules', 'builder'], { sample })}>Новое правило из текста</a>`}
    </header>
    ${!can('rules.playground') ? html`<${Notice}>Нет доступа к Playground.<//>` : html`
    <div class="playground-grid">
      <section class="builder-card">
        <label class="field"><span class="field-label">Текст / код / JSON</span>
          <textarea class="mono" rows="8" value=${sample} placeholder="Вставьте текст для проверки" onInput=${e => setSample(e.currentTarget.value)}></textarea></label>
        <div class="field"><span class="field-label" id="playground-mask-mode">Режим маскирования в Playground</span>
          <${Segmented} value=${maskMode} options=${maskOptions} onChange=${setMaskMode} labelledBy="playground-mask-mode"/>
          ${maskMode === 'alias' && html`<span class="muted small">Правила без источника псевдонимов используют текущий способ замены.</span>`}
          ${maskMode === 'token' && html`<span class="muted small">Структурные правила используют текущий способ замены.</span>`}
        </div>
        <div class="inline-trio">
          <select value=${ctx.endpoint_id} onChange=${e => setCtx({ ...ctx, endpoint_id: e.currentTarget.value })} aria-label="Эндпоинт">
            <option value="">Эндпоинт: любой</option>${endpoints.map(e => html`<option value=${e.id}>${e.label}</option>`)}</select>
          <input class="mono" type="text" placeholder="JSON Path" aria-label="JSON Path" value=${ctx.path} onInput=${e => setCtx({ ...ctx, path: e.currentTarget.value })}/>
          <input class="mono" type="text" placeholder="Key" aria-label="Key" value=${ctx.key} onInput=${e => setCtx({ ...ctx, key: e.currentTarget.value })}/>
        </div>
        <div class="field"><span class="field-label" id="playground-rules">Разобрать правила отдельно (до 4)</span>
          <${Chips} value=${rules} onChange=${v => setRules(v.slice(0, 4))} suggestions=${ruleIDs} placeholder="id правила" mono/></div>
      </section>
      <${ErrorNotice} error=${error}/>
      ${!d && !error ? html`<${Loading}/>` : d && html`
        <section class="builder-card"><h2>Находки каталога</h2>
          <${Highlighted} text=${sample} spans=${spans} tone="other"/>
          ${sample && html`<${Findings} findings=${d.findings} inspected=${rules}/>`}
        </section>
        ${sample && html`<section class="builder-card"><h2>Маскирование и восстановление</h2><${RoundTrip} sample=${sample} data=${d}/></section>`}
        ${d.rules.length > 0 && html`<section class="builder-card"><h2>Разбор правил</h2>
          <div class="inspected-grid">${d.rules.map(r => html`<${Inspected} key=${r.rule_id} sample=${sample} rule=${r} catalog=${d.findings}/>`)}</div></section>`}`}
    </div>`}
  </section>`
}
