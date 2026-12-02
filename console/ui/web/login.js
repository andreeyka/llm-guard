// Sign-in screen for a console protected by LLM_GUARD_ADMIN_KEY.
import { useState } from './vendor/preact-htm.js'
import { html } from './lib.js'
import { canRememberLogin, defaultRememberLogin, login, logout, model } from './transport.js'

export function Login() {
  const [state, setState] = useState({})
  const [remember, setRemember] = useState(defaultRememberLogin)
  async function submit(event) {
    event.preventDefault()
    const key = event.currentTarget.elements.namedItem('key').value.trim()
    if (!key) return
    setState({ busy: true })
    try {
      event.currentTarget.elements.namedItem('key').value = ''
      await login(key, undefined, remember)
    } catch (e) {
      setState({ error: e.message })
    }
  }
  if (model === 'S') return html`<main class="login"><p role="status">Ожидание билета из Management Center. При истечении сессии откройте портал заново.</p></main>`
  const hint = model === 'M'
    ? (remember ? 'Введите management key CPA. Ключ сохранится в этом браузере до выхода.' : 'Введите management key CPA. Ключ остаётся только в памяти страницы.')
    : (canRememberLogin && remember ? 'Введите отдельный ключ консоли. Ключ сохранится в этом браузере до выхода.' : 'Введите отдельный ключ консоли. Ключ остаётся только в памяти страницы.')
  return html`<main class="login">
    <form class="login-card" onSubmit=${submit}>
      <img src="favicon.svg" alt="" width="32" height="32"/>
      <h1>Журнал LLM Guard</h1>
      <p class="muted">${hint}</p>
      <input type="text" name="username" autocomplete="username" value="llm-guard" hidden/>
      <label for="console-key">Ключ</label>
      <input id="console-key" name="key" type="password" autocomplete="current-password" spellcheck="false" required autofocus/>
      ${canRememberLogin && html`<label class="check"><input name="remember" type="checkbox" checked=${remember} onChange=${e => setRemember(e.currentTarget.checked)}/> Запомнить ключ</label>`}
      ${state.error && html`<p class="notice danger" role="alert">${state.error}</p>`}
      <button class="btn primary" type="submit" disabled=${state.busy}>Войти</button>
    </form>
  </main>`
}

export async function signOut() { await logout() }
