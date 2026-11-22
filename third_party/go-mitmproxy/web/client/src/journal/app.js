import { finding, hash, makeUseRead, route } from './navigation.js'
import { formatBytes, formatCount, formatDuration, journalPreview } from './preview.js'

const pageSize = 100
const columns = [
  ['no','№',45], ['method','Метод',62], ['host','Эндпоинт',130], ['path','Путь',185],
  ['size','Размер запроса',135], ['processingTime','Обработка PII',125], ['findings','Найдено PII',100],
  ['statusCode','Статус',250], ['contentType','Формат',150], ['costTime','Весь обмен',105],
]

export function makeApp(React, Table, Resizer, ViewFlow) {
  const h = React.createElement
  const useRead = makeUseRead(React)
  const link = (href,label) => h('a',{href},label)
  function requestStats(stats) {
    const coverage = n => formatCount(n) + ' из ' + formatCount(stats.requests)
    const metrics = [
      ['Запросов с размером', coverage(stats.measured)],
      ['Общий объём', formatBytes(stats.measured ? stats.total_bytes : null)],
      ['Средний размер', formatBytes(stats.measured ? stats.total_bytes / stats.measured : null)],
      ['Максимальный размер', formatBytes(stats.max_bytes)],
      ['Среднее время обработки PII', formatDuration(stats.timed_requests ? stats.total_processing_ns / stats.timed_requests : null), stats.timed_requests],
      ['Найдено элементов PII', formatCount(stats.scanned_requests ? stats.total_findings : null), stats.scanned_requests],
    ]
    return h('section',{className:'request-stats','aria-labelledby':'request-stats-heading'},
      h('h2',{id:'request-stats-heading'},'Обработка запросов'),
      h('p',null,'По всему журналу. Размер тела после распаковки, до маскирования.'),
      h('div',{className:'metric-list'},metrics.map(([name,value,measured]) =>
        h('div',{key:name},h('dl',null,h('dt',null,name),h('dd',null,value)),
          measured != null && measured < stats.requests &&
            h('small',{className:'metric-coverage'},'Учтено ' + coverage(measured))))))
  }
  function pagination(parts,rule,offset,length) {
    return h('nav',{'aria-label':'Страницы'},offset > 0 && link(hash(parts,rule,Math.max(0,offset-pageSize)),'Назад'),
      length === pageSize && link(hash(parts,rule,offset+pageSize),'Далее'))
  }
  return function App() {
    const [location, setLocation] = React.useState(route)
    const [reload,setReload] = React.useState(0)
    React.useEffect(() => {
      const navigate = () => setLocation(route())
      window.addEventListener('hashchange',navigate)
      return () => window.removeEventListener('hashchange',navigate)
    },[])
    const {parts,rule,offset} = location
    const [section,id,tab,detail] = parts
    const isFlow = section === 'flows'
    const isRules = section === 'rules'
    const query = '?limit=' + pageSize + '&offset=' + offset
    const flows = useRead(isFlow ? '/api/flows' + query : null,reload)
    const stats = useRead(!id && (isFlow || isRules) ? '/api/stats/request-sizes' : null,reload)
    const flow = useRead(isFlow && id ? '/api/flows/' + encodeURIComponent(id) : null,reload)
    const rules = useRead(isRules && !id ? '/api/rules' : null,reload)
    const hits = useRead(isRules && id && tab === 'hits' ? '/api/rules/' + encodeURIComponent(id) + '/hits' + query : null,reload)
    const yaml = useRead(isRules && detail && tab === 'versions' ? '/api/rules/' + encodeURIComponent(id) + '/versions/' + encodeURIComponent(detail) : null,reload)
    const error = flow.error || flows.error || rules.error || hits.error || yaml.error || stats.error
    const showStatus = (msg) => h('p',{role:'status',className:'journal-status'},msg)
    const listing = h('div',{className:'table-wrap-div'},
      h(Table,{striped:true,size:'sm',style:{tableLayout:'fixed'}},
        h('thead',null,h('tr',null,columns.map(([field,label,width])=>h(Resizer,{key:field,width},label)))),
        h('tbody',null,(flows.data || []).map((row,i) => {
          const fp = journalPreview(row,offset+i)
          const href = hash(['flows',row.id],rule,offset)
          const className = id === row.id ? 'tr-selected' : fp.warn ? 'tr-wait-warn' : undefined
          return h('tr',{key:row.id,className,onClick:()=>{window.location.hash=href}},
            columns.map(([field]) => h('td',{key:field},field === 'no' ?
              h('a',{href,onClick:event=>event.stopPropagation()},fp.no) : fp[field])))
        }))),
      flows.data?.length === 0 && showStatus('Обменов нет.'),pagination(['flows'],rule,offset,flows.data?.length))
    const catalog = rules.data && h('section',{className:'journal-page'},h('h1',null,'Правила'),
      rules.data.length === 0 && showStatus('Срабатываний нет.'),
      rules.data.map(row => h('article',{key:row.id},
        h('h2',null,row.id),h('p',null,'Срабатываний: ' + row.count),
        h('nav',null,
          row.revision && link(hash(['rules',row.id,'versions',row.revision],row.id),'YAML правила'),
          row.last_hit && link(hash(['flows',row.last_flow,'findings',row.last_hit],row.id),'Последнее срабатывание'),
          link(hash(['rules',row.id,'hits'],row.id),'Все срабатывания')))))
    const matching = hits.data && h('section',{className:'journal-page'},h('h1',null,'Срабатывания · ' + id),
      hits.data.length === 0 && showStatus('Срабатываний нет.'),
      h('ol',{start:offset+1},hits.data.map(hit => h('li',{key:hit.flow_id+'-'+hit.id},
        link(finding(hit,id,offset),hit.direction+' · '+hit.path+' ['+hit.start+', '+hit.end+')')))),
      pagination(['rules',id,'hits'],id,offset,hits.data.length))
    const version = yaml.data && h('section',{className:'journal-page'},h('h1',null,id+' · '+detail),
      h('pre',null,yaml.data.yaml),link(hash(['rules',id,'hits'],id,offset),'К срабатываниям правила'))
    return h('main',{className:'main-table-wrap'},
      h('header',{className:'top-control'},h('nav',null,
        link(hash(['flows']),'Обмены'),link(hash(['rules']),'Правила')),
        h('div',null,flows.dropped != null && h('span',null,'Потеряно: '+flows.dropped),
          h('button',{type:'button',onClick:()=>setReload(n=>n+1)},'Обновить'))),
      error && showStatus(error),
      stats.data && requestStats(stats.data),
      isFlow && listing, catalog, matching, version,
      flow.data && h(ViewFlow,{key:id,flow:flow.data,tab:tab||'detail',occurrence:detail,rule,offset}),
      (!isFlow && !isRules) && showStatus('Страница отсутствует.'))
  }
}
