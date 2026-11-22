const statuses = { clean: 'Проверено', observed: 'Совпадение', masked: 'Замаскировано', redacted: 'Удалено', passed: 'Пропущено без проверки', blocked: 'Заблокировано' }
export function statusLabel(status) { return statuses[status] || status }

const number = new Intl.NumberFormat('ru-RU', {maximumFractionDigits: 2})
const units = ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ', 'ПиБ']

export function formatBytes(bytes, exact = false) {
  if (!Number.isFinite(bytes) || bytes < 0) return '—'
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit++
  }
  const label = number.format(value) + ' ' + units[unit]
  return exact && unit > 0 ? label + ' (' + number.format(bytes) + ' Б)' : label
}

export function formatDuration(ns) {
  if (!Number.isFinite(ns) || ns < 0) return '—'
  if (ns > 0 && ns < 1000) return '< 1 мкс'
  if (ns < 1e6) return number.format(ns / 1000) + ' мкс'
  if (ns < 1e9) return number.format(ns / 1e6) + ' мс'
  return number.format(ns / 1e9) + ' с'
}

export function formatCount(n) {
  return Number.isFinite(n) ? number.format(n) : '—'
}

export function journalPreview(flow, index) {
  const elapsed = Date.parse(flow.finished) - Date.parse(flow.started)
  return {
    id: flow.id, no: index + 1, method: flow.method, host: flow.endpoint,
    path: flow.path, contentType: flow.format,
    statusCode: statusLabel(flow.status) + (flow.partial ? ' · Частично' : ''),
    size: formatBytes(flow.request_body_bytes),
    processingTime: formatDuration(flow.request_processing_ns),
    findings: formatCount(flow.request_findings),
    costTime: Number.isFinite(elapsed) && elapsed >= 0 ? number.format(elapsed) + ' мс' : '—',
    warn: flow.partial || flow.status === 'blocked',
  }
}
