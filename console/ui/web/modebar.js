// The header's policy chips: the active profile, the policy revision and
// rule-set updates. How each rule masks is set per rule, group, profile or
// route.
import { html, href } from './lib.js'

export function PolicyChips({ status }) {
  if (!status || status.policy_revision == null) return null
  const updates = status.rulesets_updates_available || 0
  return html`<div class="modebar">
    ${status.active_profile_name && html`<a class="chip profile" href=${href(['policy'])} title="Активный профиль">${status.active_profile_name}</a>`}
    ${status.policy_revision !== '' && html`<a class="chip mono" href=${href(['policy'], { section: 'revisions' })} title="Ревизия политики">rev #${status.policy_revision}</a>`}
    ${updates > 0 && html`<a class="chip update" href=${href(['rulesets'])} title="Доступны обновления наборов правил"><span class="update-dot"></span>${updates}</a>`}
  </div>`
}
