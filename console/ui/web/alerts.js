import { html, href, formatTime, formatCount, Notice, Loading } from './lib.js'

const kinds = {
  reload: 'Загрузка правил', spike: 'Рост срабатываний', drop: 'Падение срабатываний',
  false_positive: 'Ложные срабатывания', observe_skipped: 'Пропуски наблюдения',
}

export function Alerts({ result }) {
  const data = result.data
  const recovered = data && Date.parse(data.webhook.last_success_at) > Date.parse(data.webhook.last_error_at)
  return html`<section class="page">
    <h1>Оповещения</h1>
    ${result.error && html`<${Notice} tone="danger">${result.error}<//>`}
    ${!data && result.loading && html`<${Loading}/>`}
    ${data && html`
      <p>Вебхук: ${data.webhook.configured ? 'настроен' : 'не настроен'}</p>
      ${data.webhook.last_error && html`<${Notice} tone=${recovered ? 'info' : 'warn'}>${recovered && 'Соединение с вебхуком восстановлено. '}Ошибок доставки: ${formatCount(data.webhook.failures)}. Последняя ошибка: ${data.webhook.last_error}<//>`}
      ${!data.alerts.length && html`<${Notice}>Оповещений пока нет.<//>`}
      <ul class="history">${data.alerts.map(a => {
        const t = formatTime(a.at)
        return html`<li class="history-item history-body">
          <div class="history-actions"><time dateTime=${a.at}>${t.date} ${t.time}</time>
            <span class=${'badge ' + (a.resolved ? 'ok' : 'warn')}>${a.resolved ? 'Устранено' : 'Активно'}</span>
            <strong>${kinds[a.kind]}</strong>
            ${a.rule && html`<a href=${href(['rules', a.rule])}>${a.rule}</a>`}
          </div><p>${a.message}</p>
        </li>`
      })}</ul>`}
  </section>`
}
