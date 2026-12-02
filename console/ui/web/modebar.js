// The header's policy chips: the active profile, the policy revision,
// rule-set updates and, only while the gateway is not simply masking, a
// warning chip with the emergency mode and its TTL. The mode is switched on
// the policy page; how each rule masks is set per rule and group.
import { html, href, useNow, formatLeft, formatStamp, modeLabel, modeTone } from './lib.js'

export function PolicyChips({ status }) {
  const now = useNow(1000, !!status?.mode_expires_at)
  if (!status || !status.mode) return null
  const updates = status.rulesets_updates_available || 0
  return html`<div class="modebar">
    ${status.mode !== 'mask' && html`<a class=${'mode-pill tone-' + modeTone(status.mode)} href=${href(['policy'])}
      title="Шлюз в аварийном режиме для всех правил. Сменить — на странице политики">
      <span class="dot"></span><strong>${modeLabel(status.mode)}</strong>
      ${status.mode_expires_at && html`<span class="ttl" title=${'До ' + formatStamp(status.mode_expires_at)}>◷ ${formatLeft(status.mode_expires_at, now)}</span>`}
    </a>`}
    ${status.active_profile_name && html`<a class="chip profile" href=${href(['policy'])} title="Активный профиль">${status.active_profile_name}</a>`}
    ${status.policy_revision != null && status.policy_revision !== '' && html`<a class="chip mono" href=${href(['policy'], { section: 'revisions' })} title="Ревизия политики">rev #${status.policy_revision}</a>`}
    ${updates > 0 && html`<a class="chip update" href=${href(['rulesets'])} title="Доступны обновления наборов правил"><span class="update-dot"></span>${updates}</a>`}
  </div>`
}
