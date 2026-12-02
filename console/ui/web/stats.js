import { html, useApi, formatBytes, formatCount, formatDuration, Notice, Loading } from './lib.js'

export function Stats({ status }) {
  const stats = useApi('journal.stats')
  const s = stats.data
  let body
  if (stats.error) body = html`<${Notice} tone="danger">${stats.error}<//>`
  else if (!s) body = html`<${Loading}/>`
  else {
    const coverage = n => formatCount(n) + ' из ' + formatCount(s.requests)
    const metrics = [
      ['Запросов с размером', coverage(s.measured)],
      ['Общий объём', formatBytes(s.measured ? s.total_bytes : null)],
      ['Средний размер', formatBytes(s.measured ? s.total_bytes / s.measured : null)],
      ['Максимальный размер', formatBytes(s.max_bytes)],
      ['Среднее время обработки PII', formatDuration(s.timed_requests ? s.total_processing_ns / s.timed_requests : null), s.timed_requests],
      ['Максимальное время обработки PII', formatDuration(s.max_processing_ns), s.timed_requests],
      ['Найдено элементов PII', formatCount(s.scanned_requests ? s.total_findings : null), s.scanned_requests],
    ]
    body = html`<div class="cards">${metrics.map(([name, value, measured]) => html`<div class="metric">
      <dl><dt>${name}</dt><dd>${value}</dd></dl>
      ${measured != null && measured < s.requests && html`<small class="metric-coverage">Учтено ${coverage(measured)}</small>`}
    </div>`)}</div>`
  }
  return html`<section class="page" aria-labelledby="stats-heading">
    <h1 id="stats-heading">Обработка запросов</h1>
    <p class="muted">По всему журналу за срок хранения. Размер тела после распаковки, до маскирования.</p>
    ${body}
    ${status && html`<h2>Журнал</h2><dl class="kv">
      <div><dt>Хранение</dt><dd>${formatCount(Math.round(status.capture?.retention_seconds / 3600))} ч</dd></div>
      <div><dt>Сохраняется</dt><dd>${!status.capture?.store_bodies ? 'только метаданные' : status.capture?.store_originals ? 'оригиналы и маскированные копии' : 'только маскированные копии'}</dd></div>
      <div><dt>Лимит тела</dt><dd>${formatBytes(status.capture?.body_limit_bytes)}</dd></div>
      <div><dt>Размер на диске</dt><dd>${formatBytes(status.disk_bytes)}</dd></div>
      <div><dt>Потеряно записей</dt><dd>${formatCount(status.dropped)}</dd></div>
    </dl>`}
  </section>`
}
