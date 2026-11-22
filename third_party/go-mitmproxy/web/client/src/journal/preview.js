const statuses = { clean: 'Проверено', observed: 'Совпадение', masked: 'Замаскировано', redacted: 'Удалено', passed: 'Пропущено без проверки', blocked: 'Заблокировано' }
export function statusLabel(status) { return statuses[status] || status }

export function journalPreview(flow, index) {
  const elapsed = Date.parse(flow.finished) - Date.parse(flow.started)
  return {
    id: flow.id, no: index + 1, method: flow.method, host: flow.endpoint,
    path: flow.path, contentType: flow.format, statusCode: statusLabel(flow.status),
    size: flow.partial ? 'Частично' : '—',
    costTime: Number.isFinite(elapsed) && elapsed >= 0 ? elapsed + ' ms' : '—',
    warn: flow.partial || flow.status === 'blocked', waitIntercept: false,
  }
}
