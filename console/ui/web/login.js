// Sign-in screen for a console protected by LLM_GUARD_ADMIN_KEY.
import { useState } from './vendor/preact-htm.js'
import { html } from './lib.js'
import { login, logout, model } from './transport.js'

// The credential lives only in the transport module until logout or reload.
export function Login() {
  const [state, setState] = useState({})
  async function submit(event) {
    event.preventDefault()
    const key = event.currentTarget.elements.namedItem('key').value.trim()
    if (!key) return
    setState({ busy: true })
    try {
      event.currentTarget.elements.namedItem('key').value = ''
      await login(key)
    } catch (e) {
      setState({ error: e.message })
    }
  }
  if (model === 'S') return html`<main class="login"><p role="status">Ожидание билета из Management Center. При истечении сессии откройте портал заново.</p></main>`
  return html`<main class="login">
    <form class="login-card" onSubmit=${submit}>
      <img src="favicon.svg" alt="" width="32" height="32"/>
      <h1>Журнал LLM Guard</h1>
      <p class="muted">${model === 'M' ? 'Введите management key CPA. Ключ остаётся только в памяти страницы.' : 'Введите отдельный ключ консоли. Ключ остаётся только в памяти страницы.'}</p>
      <input type="text" name="username" autocomplete="username" value="llm-guard" hidden/>
      <label for="console-key">Ключ</label>
      <input id="console-key" name="key" type="password" autocomplete="current-password" spellcheck="false" required autofocus/>
      ${state.error && html`<p class="notice danger" role="alert">${state.error}</p>`}
      <button class="btn primary" type="submit" disabled=${state.busy}>Войти</button>
    </form>
  </main>`
}

export async function signOut() { await logout() }
