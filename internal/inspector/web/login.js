// Sign-in screen for a console protected by LLM_GUARD_ADMIN_KEY.
import { useState } from './vendor/preact-htm.js'
import { html, actorHeaders } from './lib.js'

// The key is exchanged once for an HttpOnly cookie, so page scripts never keep it.
export function Login() {
  const [state, setState] = useState({})
  async function submit(event) {
    event.preventDefault()
    const key = event.currentTarget.elements.namedItem('key').value.trim()
    if (!key) return
    setState({ busy: true })
    try {
      const res = await fetch('/api/v1/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...actorHeaders() },
        body: JSON.stringify({ key }),
      })
      if (res.ok) {
        location.reload()
        return
      }
      setState({ error: res.status === 401 ? 'Ключ не подошёл.' : 'Не удалось войти.' })
    } catch {
      setState({ error: 'Сервер недоступен.' })
    }
  }
  return html`<main class="login">
    <form class="login-card" onSubmit=${submit}>
      <img src="/favicon.svg" alt="" width="32" height="32"/>
      <h1>Журнал LLM Guard</h1>
      <p class="muted">Введите ключ консоли — значение <code>LLM_GUARD_ADMIN_KEY</code>.</p>
      <input type="text" name="username" autocomplete="username" value="llm-guard" hidden/>
      <label for="console-key">Ключ</label>
      <input id="console-key" name="key" type="password" autocomplete="current-password" spellcheck="false" required autofocus/>
      ${state.error && html`<p class="notice danger" role="alert">${state.error}</p>`}
      <button class="btn primary" type="submit" disabled=${state.busy}>Войти</button>
    </form>
  </main>`
}

export async function signOut() {
  try {
    await fetch('/api/v1/session', { method: 'DELETE', headers: actorHeaders() })
  } finally {
    location.reload()
  }
}
