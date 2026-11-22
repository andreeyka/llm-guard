export function route() {
  const hash = location.hash.slice(1) || '/flows'
  const i = hash.indexOf('?')
  const path = i < 0 ? hash : hash.slice(0, i)
  const query = new URLSearchParams(i < 0 ? '' : hash.slice(i + 1))
  let parts
  try { parts = path.split('/').slice(1).map(decodeURIComponent) }
  catch { parts = [] }
  const offset = Number(query.get('offset') || 0)
  return { parts, rule: query.get('rule') || '', offset: Number.isSafeInteger(offset) && offset >= 0 ? offset : 0 }
}

export function hash(parts, rule = '', offset = 0) {
  const query = new URLSearchParams()
  if (rule) query.set('rule', rule)
  if (offset) query.set('offset', String(offset))
  return '#/' + parts.map(encodeURIComponent).join('/') + (query.size ? '?' + query : '')
}

export function finding(hit, rule = '', offset = 0) {
  return hash(['flows', hit.flow_id, 'findings', hit.id], rule, offset)
}

export function makeUseRead(React) {
  return function useRead(url, reload) {
    const key = url + ':' + reload
    const [result, setResult] = React.useState({})
    React.useEffect(() => {
      if (!url) return
      const controller = new AbortController()
      async function read() {
        try {
          const response = await fetch(url, { signal: controller.signal })
          if (!response.ok) throw new Error(response.status === 404 ? 'Запись отсутствует или срок хранения истёк.' : 'Журнал недоступен.')
          const data = await response.json()
          if (!controller.signal.aborted) setResult({ key, data, dropped: response.headers.get('X-Journal-Dropped') })
        } catch (e) {
          if (!controller.signal.aborted) setResult({ key, error: e.message })
        }
      }
      read()
      return () => controller.abort()
    }, [url, key])
    return result.key === key ? result : {}
  }
}
