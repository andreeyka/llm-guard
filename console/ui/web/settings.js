// #/settings — KPI strip (journal disk, PII processing, alerts), host
// security switches gated by host_capabilities, and YAML v2 backup export/import.
import { useState } from './vendor/preact-htm.js'
import { html, href, apiGet, useApi, useMutation, can, Toggle, Segmented, ErrorNotice, Notice, Loading,
  formatBytes, formatCount, formatDuration, formatTime, formatStamp, download } from './lib.js'

const alertKinds = {
  reload: 'Загрузка правил',
  spike: 'Рост срабатываний',
  drop: 'Падение срабатываний',
  false_positive: 'Ложные срабатывания',
  observe_skipped: 'Пропуски наблюдения',
}

function retentionText(sec) {
  if (!Number.isFinite(sec) || sec <= 0) return 'Хранение: —'
  if (sec >= 86400) return `Хранение: ${formatCount(Math.round(sec / 86400))} дн.`
  return `Хранение: ${formatCount(Math.max(1, Math.round(sec / 3600)))} ч`
}

function StatsDetail({ stats, status }) {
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
    body = html`<div class="cards">${metrics.map(([name, value, measured]) => html`<div class="metric" key=${name}>
      <dl><dt>${name}</dt><dd>${value}</dd></dl>
      ${measured != null && measured < s.requests && html`<small class="metric-coverage">Учтено ${coverage(measured)}</small>`}
    </div>`)}</div>`
  }
  return html`<div class="panel">
    <h2>Подробная статистика обработки PII</h2>
    <p class="muted small">По всему журналу за срок хранения. Размер тела после распаковки, до маскирования.</p>
    ${body}
    ${status && html`<h3>Журнал</h3><dl class="kv compact">
      <div><dt>Хранение</dt><dd>${formatCount(Math.round((status.capture?.retention_seconds || 0) / 3600))} ч</dd></div>
      <div><dt>Сохраняется</dt><dd>${!status.capture?.store_bodies ? 'только метаданные' : status.capture?.store_originals ? 'оригиналы и маскированные копии' : 'только маскированные копии'}</dd></div>
      <div><dt>Лимит тела</dt><dd>${formatBytes(status.capture?.body_limit_bytes)}</dd></div>
      <div><dt>Размер на диске</dt><dd>${formatBytes(status.disk_bytes)}</dd></div>
      <div><dt>Потеряно записей</dt><dd>${formatCount(status.dropped)}</dd></div>
    </dl>`}
  </div>`
}

function AlertsDetail({ alerts }) {
  const data = alerts?.data
  const recovered = data && Date.parse(data.webhook?.last_success_at) > Date.parse(data.webhook?.last_error_at)
  return html`<div class="panel">
    <h2>Оповещения</h2>
    ${alerts?.error && html`<${Notice} tone="danger">${alerts.error}<//>`}
    ${!data && alerts?.loading && html`<${Loading}/>`}
    ${data && html`
      <p class="muted small">Вебхук: ${data.webhook?.configured ? 'настроен' : 'не настроен'}</p>
      ${data.webhook?.last_error && html`<${Notice} tone=${recovered ? 'info' : 'warn'}>${recovered && 'Соединение с вебхуком восстановлено. '}Ошибок доставки: ${formatCount(data.webhook.failures)}. Последняя ошибка: ${data.webhook.last_error}<//>`}
      ${!data.alerts?.length ? html`<${Notice}>Оповещений пока нет.<//>` : html`
        <ul class="alert-list">${data.alerts.map((a, idx) => {
          const t = formatTime(a.at)
          return html`<li class="alert-item" key=${idx}>
            <div class="alert-head">
              <time class="muted small" dateTime=${a.at}>${t.date} ${t.time}</time>
              <span class=${'badge ' + (a.resolved ? 'ok' : 'warn')}>${a.resolved ? 'Устранено' : 'Активно'}</span>
              <strong>${alertKinds[a.kind] || a.kind}</strong>
              ${a.rule && html`<a class="mono small" href=${href(['rules', a.rule])}>${a.rule}</a>`}
            </div>
            <p>${a.message}</p>
          </li>`
        })}</ul>`}`}
  </div>`
}

function KpiStrip({ status, stats, alerts, showStats, setShowStats, showAlerts, setShowAlerts }) {
  const s = stats.data
  const ad = alerts?.data
  const webhookRecovered = ad && Date.parse(ad.webhook?.last_success_at) > Date.parse(ad.webhook?.last_error_at)
  const webhookBroken = !!(ad?.webhook?.last_error && !webhookRecovered)
  const dropped = status?.dropped || 0
  return html`<div class="kpi-grid">
    <article class=${'kpi-card' + (dropped > 0 ? ' warn' : '')}>
      <span class="kpi-label">Журнал на диске</span>
      <span class="kpi-value">${status ? formatBytes(status.disk_bytes) : '—'}</span>
      <div class="kpi-meta">
        <span>${status ? retentionText(status.capture?.retention_seconds) : 'Хранение: —'}</span>
        ${dropped > 0 && html`<span class="badge warn">Потеряно: ${formatCount(dropped)}</span>`}
      </div>
    </article>
    <article class="kpi-card">
      <span class="kpi-label">Обработка PII</span>
      <span class="kpi-value">${s ? formatDuration(s.timed_requests ? s.total_processing_ns / s.timed_requests : null) : '—'}</span>
      <div class="kpi-meta">
        <span>${s ? `Запросов: ${formatCount(s.requests)} · Находок: ${formatCount(s.scanned_requests ? s.total_findings : 0)}` : (stats.error ? stats.error : 'Загрузка…')}</span>
      </div>
      <div class="kpi-foot">
        <button type="button" class="link small" aria-expanded=${showStats} onClick=${() => setShowStats(v => !v)}>
          ${showStats ? 'Скрыть статистику' : 'Подробная статистика'}
        </button>
      </div>
    </article>
    <article class=${'kpi-card' + ((ad?.active > 0 || webhookBroken) ? ' warn' : '')}>
      <span class="kpi-label">Оповещения</span>
      <span class="kpi-value">${ad ? formatCount(ad.active) : '—'}</span>
      <div class="kpi-meta">
        <span>Вебхук: ${!ad ? (alerts?.error ? 'ошибка' : '—') : ad.webhook?.configured ? (webhookBroken ? 'ошибка доставки' : 'настроен') : 'не настроен'}</span>
      </div>
      ${ad && html`<div class="kpi-foot">
        <button type="button" class="link small" aria-expanded=${showAlerts} onClick=${() => setShowAlerts(v => !v)}>
          ${showAlerts ? 'Скрыть список' : `Показать (${formatCount(ad.alerts?.length || 0)})`}
        </button>
      </div>`}
    </article>
  </div>`
}

function HostSecurity({ data, reload }) {
  const caps = data.host_capabilities || {}
  const sec = data.policy?.security || {}
  const m = useMutation()
  const control = can('policy.security_set')
  const set = async (k, v) => {
    try {
      await m.run('policy.security_set', { security: { ...sec, [k]: v } })
      reload()
    } catch { /* shown */ }
  }
  const cards = [
    {
      k: 'provider_credentials',
      title: 'Запретить передачу токенов удалённых MCP-серверов',
      text: 'Отклонять (HTTP 422) запросы, в которых клиент передаёт провайдеру токен авторизации внешнего MCP-сервера или коннектора.',
      on: sec.provider_credentials === 'block',
      value: on => on ? 'block' : 'allow',
      state: sec.provider_credentials === 'block' ? 'block' : 'allow',
    },
    {
      k: 'observe_strict',
      title: 'Строгий режим при ошибке сканирования',
      text: 'Даже для правил в режиме наблюдения блокировать запрос, если сканирование не удалось выполнить.',
      on: !!sec.observe_strict,
      value: on => on,
    },
    {
      k: 'audit_required',
      title: 'Обязательная запись в журнал',
      text: 'Синхронно записывать события в журнал и отклонять запрос, если журнал недоступен или не смог сохранить запись.',
      on: !!sec.audit_required,
      value: on => on,
    },
    caps.supports_on_unsupported && {
      k: 'on_unsupported',
      title: 'Неподдерживаемые форматы',
      text: 'Блокировать запросы, тело которых не удаётся разобрать.',
      on: sec.on_unsupported !== 'pass',
      value: on => on ? 'block' : 'pass',
      state: sec.on_unsupported || 'block',
    },
    caps.supports_file_operations && {
      k: 'file_operations',
      title: 'Файловые операции',
      text: 'Блокировать загрузку файлов через Files API.',
      on: sec.file_operations !== 'allow',
      value: on => on ? 'block' : 'allow',
      state: sec.file_operations || 'block',
    },
  ].filter(Boolean)

  const telemetryOptions = [
    ['mask', 'Маскировать', 'mask', 'Маскировать строки в телеметрии как обычно'],
    ['drop', 'Гасить (200 OK)', '', 'Отвечать локально 200 OK / Grpc-Status 0, ничего не отправляя наружу'],
    ['block', 'Блокировать (422)', 'redact', 'Отклонять телеметрию с HTTP 422 / ошибкой gRPC'],
  ]
  const telemetryValue = sec.telemetry || 'mask'

  return html`<section>
    <h2>Безопасность хоста</h2>
    <p class="muted small">Защитные настройки хоста <code>${data.host_kind || '—'}</code>. Показаны только параметры, поддерживаемые этим хостом.</p>
    <${ErrorNotice} error=${m.error}/>
    <div class="security-grid">
      ${cards.map(c => html`<article class=${'security-card' + (c.on ? ' on' : '')} key=${c.k}>
        <header><h3>${c.title}</h3><${Toggle} checked=${c.on} disabled=${!control || m.busy} label=${c.title} onChange=${on => set(c.k, c.value(on))}/></header>
        <p class="muted small">${c.text}</p>
        ${c.state && html`<code class="small subtle">${c.k}: ${c.state}</code>`}
      </article>`)}
      ${caps.supports_telemetry_policy && html`<article class=${'security-card' + (telemetryValue !== 'mask' ? ' on' : '')} key="telemetry">
        <header><h3>Телеметрия агентов</h3></header>
        <p class="muted small">Что делать с запросами на эндпоинты телеметрии (OTLP, аналитика, метрики агентов). Функциональные запросы не затрагиваются.</p>
        <${Segmented} small value=${telemetryValue} options=${telemetryOptions} disabled=${!control || m.busy} label="Телеметрия агентов" onChange=${v => set('telemetry', v)}/>
        <code class="small subtle">telemetry: ${telemetryValue}</code>
      </article>`}
    </div>
  </section>`
}

function BackupSection({ data, reload }) {
  const [importing, setImporting] = useState(null)
  const [imported, setImported] = useState(false)
  const [exportError, setExportError] = useState(null)
  const m = useMutation()

  const exportPolicy = async () => {
    setExportError(null)
    try {
      const x = await apiGet('policy.export')
      const ext = x.format === 'yaml' ? 'yaml' : 'json'
      const mime = x.format === 'yaml' ? 'application/yaml' : 'application/json'
      download(`llm-guard-policy-v${x.version}.${ext}`, x.data, mime)
    } catch (e) { setExportError(e) }
  }

  const pickFile = e => {
    const f = e.currentTarget.files?.[0]
    if (!f) return
    setExportError(null)
    setImported(false)
    f.text()
      .then(text => setImporting({ name: f.name, text }))
      .catch(err => setExportError(err))
    e.currentTarget.value = ''
  }

  const doImport = async () => {
    try {
      await m.run('policy.import', { data: importing.text })
      setImporting(null)
      setImported(true)
      reload()
    } catch { /* shown */ }
  }

  return html`<section class="panel" style="margin-top: 1.25rem">
    <div class="section-head" style="margin-bottom: .5rem">
      <div>
        <h2 style="margin: 0">Резервная копия</h2>
        <p class="muted small">Экспорт и импорт всей конфигурации политики в формате YAML (schema_version: 2). Версия: <strong>v${formatCount(data.version)}</strong>${data.updated_at ? ` · ${formatStamp(data.updated_at)}` : ''}.</p>
      </div>
    </div>
    <div class="row-actions">
      ${can('policy.export') && html`<button type="button" class="btn" onClick=${exportPolicy}>Экспорт YAML</button>`}
      ${can('policy.import') && html`<label class="btn">Импорт YAML<input type="file" accept=".yaml,.yml,.json,application/yaml,text/yaml,application/json" hidden onChange=${pickFile}/></label>`}
    </div>
    ${importing && html`<div class="panel warn" style="margin-top: .75rem; margin-bottom: 0">
      <h3>Импорт «${importing.name}»</h3>
      <p class="small">Файл (${formatCount(importing.text.length)} символов) полностью заменит текущую политику (ожидается формат schema_version: 2).</p>
      <div class="row-actions">
        <button type="button" class="btn danger" disabled=${m.busy} onClick=${doImport}>${m.busy ? 'Импорт…' : 'Импортировать'}</button>
        <button type="button" class="btn" disabled=${m.busy} onClick=${() => setImporting(null)}>Отмена</button>
      </div>
    </div>`}
    ${imported && !m.error && html`<${Notice} tone="ok">Политика успешно импортирована.<//>`}
    <${ErrorNotice} error=${m.error || exportError}/>
  </section>`
}

export function Settings({ status, alerts, onChanged }) {
  const [tick, setTick] = useState(0)
  const [showStats, setShowStats] = useState(false)
  const [showAlerts, setShowAlerts] = useState(false)
  const policy = useApi('policy.get', {}, tick)
  const stats = useApi('journal.stats', {}, tick)
  const reload = () => { setTick(t => t + 1); onChanged?.() }
  const d = policy.data
  return html`<section class="page wide">
    <header class="page-head">
      <div><h1>Настройки</h1>
        <p class="muted">Состояние журнала, защитные настройки хоста и резервное копирование политики.</p></div>
    </header>
    <${KpiStrip} status=${status} stats=${stats} alerts=${alerts}
      showStats=${showStats} setShowStats=${setShowStats} showAlerts=${showAlerts} setShowAlerts=${setShowAlerts}/>
    ${showStats && html`<${StatsDetail} stats=${stats} status=${status}/>`}
    ${showAlerts && html`<${AlertsDetail} alerts=${alerts}/>`}
    ${policy.error ? html`<${ErrorNotice} error=${policy.problem || policy.error}/>`
      : !d ? html`<${Loading}/>`
      : html`
        ${d.last_error && html`<${Notice} tone="danger" role="alert">Ошибка применения политики: ${d.last_error}<//>`}
        <${HostSecurity} data=${d} reload=${reload}/>
        <${BackupSection} data=${d} reload=${reload}/>`}
  </section>`
}
