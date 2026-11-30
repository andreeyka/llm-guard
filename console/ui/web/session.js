// Credentials live only in this module's memory. Never read storage or URL.
export function scopedSession(config, accept, failure, env = window) {
  if (env.parent === env || !config.mc_origins?.length) {
    failure('Откройте портал из Management Center.'); return () => {}
  }
  let origin = null
  const nonce = btoa(String.fromCharCode(...env.crypto.getRandomValues(new Uint8Array(32)))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
  const seen = new Set()
  let initial = true, pending = false, active = true
  const status = (n, state) => env.parent.postMessage({ type: 'llmguard.console.status', schema: 1, instance_id: config.instance_id, nonce: n, status: state }, origin)
  async function receive(event) {
    const d = event.data
    if (!active || pending || event.source !== env.parent || !config.mc_origins.includes(event.origin) || (origin && event.origin !== origin) || !d || d.type !== 'llmguard.console.ticket') return
    const b = d.binding
    if (d.schema !== 1 || d.instance_id !== config.instance_id || !b || b.audience !== 'llm-guard-console' || b.instance_id !== config.instance_id || b.origin !== env.location.origin || !/^[A-Za-z0-9_-]{43}$/.test(b.nonce) || !/^[A-Za-z0-9_-]{43}$/.test(d.ticket) || seen.has(b.nonce) || (initial && b.nonce !== nonce)) return
    origin = event.origin
    seen.add(b.nonce); pending = true
    try {
      const response = await env.fetch(config.base_path + 'ticket/exchange', { method: 'POST', credentials: 'omit', cache: 'no-store', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ schema: 1, instance_id: config.instance_id, ticket: d.ticket, binding: b }) })
      if (!active) return
      if (!response.ok) { status(b.nonce, response.status === 401 ? 'expired' : response.status === 403 ? 'origin_mismatch' : 'exchange_failed'); failure('Обмен билета отклонён сервером.'); return }
      const session = await response.json()
      if (!active) return
      if (session.schema !== 1 || session.instance_id !== config.instance_id || !/^[A-Za-z0-9_-]{43}$/.test(session.session) || session.principal?.model !== 'S' || session.principal.instance_id !== config.instance_id) throw new Error()
      initial = false
      await accept(session.session, session.principal)
      status(b.nonce, 'ready')
    } catch { if (active) { status(b.nonce, 'exchange_failed'); failure('Не удалось обменять билет.'); } }
    finally { pending = false }
  }
  env.addEventListener('message', receive)
  for (const target of config.mc_origins) env.parent.postMessage({ type: 'llmguard.console.ready', schema: 1, instance_id: config.instance_id, nonce }, target)
  return () => { active = false; env.removeEventListener('message', receive) }
}
