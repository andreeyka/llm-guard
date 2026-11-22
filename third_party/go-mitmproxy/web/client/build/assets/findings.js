import { finding, hash } from './navigation.js'

// Preserve recorded wire ranges, including JSON escapes and interleaved SSE
// frames. Go measures bytes, while JavaScript string indexes use UTF-16.
export function highlight(body, hit, output) {
  if (!body?.available) return
  const single = output ? {start:hit.output_start,end:hit.output_end} : {start:hit.start,end:hit.end}
  const spans = !output && hit.source_parts?.length ? hit.source_parts : [single]
  const bytes = new TextEncoder().encode(body.text)
  const decoder = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true})
  const parts = []
  let cursor = 0
  try {
    for (const {start,end} of spans) {
      if (!Number.isInteger(start) || !Number.isInteger(end) || start < cursor || end <= start || end > bytes.length) return
      parts.push(decoder.decode(bytes.subarray(cursor,start)),decoder.decode(bytes.subarray(start,end)))
      cursor = end
    }
    parts.push(decoder.decode(bytes.subarray(cursor)))
    return parts
  } catch { return }
}

export function makeFindings(React) {
  const h = React.createElement
  return function Findings({flow, occurrence, rule, offset}) {
    const hits = flow.hits || []
    const hit = hits.find(item => item.id === occurrence)
    if (occurrence && !hit) return h('p',{role:'status'}, 'Срабатывание отсутствует.')
    if (!hit) return hits.length ? h('ol', null, hits.map(item =>
      h('li', {key:item.id}, h('a',{href:finding(item,rule,offset)}, item.rule_id + ' · ' + item.path + ' · ' + item.start)))) :
      h('p', null, 'Срабатываний нет.')
    const response = hit.direction === 'response'
    const sides = response ? [['Ответ провайдера', flow.received_response], ['Ответ клиенту', flow.client_response]] :
      [['Исходный запрос', flow.original_request], ['Запрос провайдеру', flow.sent_request]]
    return h('section', {className:'journal-finding'},
      h('h2',null, hit.rule_id), h('p', null, (response ? 'Ответ' : 'Запрос') + ' · ' + hit.path + ' · ' + hit.type),
      h('p', null, 'Исходное значение: ', h('code',null,hit.original || 'Скрыто')),
      h('p', null, 'Подмена: ', h('code',null,hit.replacement || '—')),
      hit.source_flow_id && hit.source_id && h('a',{href:finding({flow_id:hit.source_flow_id,id:hit.source_id},rule,offset)},'Исходное срабатывание'),
      hit.frames?.length > 0 && h('p', null, 'Кадры: ', hit.frames.join(', ')),
      sides.map(([label,body],index) => {
        const parts = highlight(body, hit, index === 1)
        return h('section',{key:label},h('h3',null,label),
          parts ? h('pre',null,parts.map((part,i)=>i%2 ? h('mark',{key:i},part) : part)) :
            h('p',null,body?.available ? 'Точный фрагмент недоступен.' : 'Текст не сохранён.'),
          body?.truncated && h('p',null,'Тело усечено.'))
      }),
      h('a',{href:hash(['rules',hit.rule_id,'versions',hit.revision],rule,offset)},'YAML правила'))
  }
}
