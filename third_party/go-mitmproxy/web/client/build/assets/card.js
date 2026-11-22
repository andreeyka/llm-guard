import { formatBytes, formatCount, formatDuration, statusLabel } from './preview.js'
import { hash } from './navigation.js'

export function makeViewFlow(React, ResizerItem, Findings) {
  const h = React.createElement
  return function ViewFlow({flow,tab,occurrence,rule,offset}) {
    const [width, setWidth] = React.useState(() => Math.min(window.innerWidth * .63, 900))
    const home = hash(rule ? ['rules',rule,'hits'] : ['flows'], rule, offset)
    const tabs = [['detail','Обмен'], ['request','Запрос'], ['response','Ответ'], ['findings','Срабатывания']]
    const bodyBlock = ([label,body]) => h('details',{key:label,open:true},
      h('summary',null,label), body?.truncated && h('p',null,'Тело усечено.'),
      h('pre',null,body?.available ? body.text : 'Текст не сохранён.'))
    const meta = [['Эндпоинт',flow.endpoint],['Путь',flow.path],['Формат',flow.format],
      ['Статус',statusLabel(flow.status)],['Причина',flow.reason],['Версия',flow.revision]]
    return h('aside',{className:'flow-detail',style:{width}, 'aria-label':'Карточка обмена'},
      h(ResizerItem,{width,setWidth,left:0,minWidth:320,maxWidth:window.innerWidth-24}),
      h('div',{className:'header-tabs'},
        h('a',{href:home},rule ? 'К срабатываниям правила' : 'К списку обменов'),
        h('h1',null,flow.method + ' ' + flow.path),
        h('nav',{'aria-label':'Разделы обмена'},tabs.map(([id,label]) =>
          h('a',{key:id,href:hash(['flows',flow.id,id],rule,offset),className:tab===id?'selected':''},label)))),
      h('div',{className:'journal-card-body'},
        h('dl',{className:'request-metrics'},
          h('div',{className:'request-size'},h('dt',null,'Размер запроса до маскирования'),
            h('dd',null,flow.request_body_bytes == null ? 'Неизвестен' : formatBytes(flow.request_body_bytes, true))),
          h('div',{className:'request-processing'},h('dt',null,'Обработка PII'),h('dd',null,formatDuration(flow.request_processing_ns))),
          h('div',{className:'request-findings'},h('dt',null,'Найдено элементов PII'),h('dd',null,formatCount(flow.request_findings)))),
        flow.partial && h('p',{className:'alert alert-warning'},'Поток получен не полностью'),
        tab === 'detail' && h('dl',null,meta.filter(([,v])=>v).map(([k,v])=>h('div',{key:k}, h('dt',null,k),h('dd',null,v)))),
        tab === 'request' && [['Исходный запрос',flow.original_request],['Запрос провайдеру',flow.sent_request]].map(bodyBlock),
        tab === 'response' && [['Ответ провайдера',flow.received_response],['Ответ клиенту',flow.client_response]].map(bodyBlock),
        tab === 'findings' && h(Findings,{flow,occurrence,rule,offset})))
  }
}
