// GlobalModeBar is the always-visible policy state in the header: mode pill
// with TTL countdown, active profile, policy revision, rule-set update dot and
// a quick switcher popover (PUT policy/mode) with one-step rollback.
import { useEffect, useRef, useState } from './vendor/preact-htm.js'
import { html, href, apiGet, useMutation, can, useNow, formatLeft, formatStamp, modeLabel, modeTone, ttlOptions, Segmented, ReasonField, ErrorNotice } from './lib.js'

const choices = [
  ['mask:classic', 'Mask (Classic)', 'mask', 'Плейсхолдеры [dlp:type:id]'],
  ['mask:aliases', 'Mask (Aliases)', 'mask-alias', 'Правдоподобные псевдонимы, восстанавливаются в ответе'],
  ['redact', 'Redact', 'redact', 'Удаление без восстановления'],
  ['observe', 'Observe (Dry-Run)', 'observe', 'Только журнал, трафик не меняется'],
]

function Switcher({ status, onClose, onChanged }) {
  const current = status.mode === 'mask' ? 'mask:' + (status.mask_style || 'classic') : status.mode || 'mask:classic'
  const [choice, setChoice] = useState(current)
  const [domain, setDomain] = useState(status.alias_domain || '')
  const [ttl, setTTL] = useState(0)
  const [reason, setReason] = useState('')
  const [previous, setPrevious] = useState(null)
  const [confirmRollback, setConfirmRollback] = useState(false)
  const m = useMutation()
  const ref = useRef(null)
  const control = can('policy.mode_set')
  useEffect(() => {
    const away = e => { if (ref.current && !ref.current.contains(e.target) && !e.target.closest?.('.mode-pill')) onClose() }
    const esc = e => { if (e.key === 'Escape') onClose() }
    addEventListener('mousedown', away); addEventListener('keydown', esc)
    if (can('policy.revisions')) apiGet('policy.revisions', { limit: 2 }).then(r => setPrevious(r.items?.[1] || null), () => {})
    return () => { removeEventListener('mousedown', away); removeEventListener('keydown', esc) }
  }, [])
  const [mode, style] = choice.split(':')
  const apply = async e => {
    e.preventDefault()
    const body = { mode, mask_style: style || status.mask_style || 'classic', reason }
    if (style === 'aliases' && domain.trim()) body.alias_domain = domain.trim()
    if (ttl) body.ttl_seconds = ttl
    try { await m.run('policy.mode_set', body); onChanged(); onClose() } catch { /* shown */ }
  }
  const rollback = async () => {
    try { await m.run('policy.rollback', { target_revision: previous.rev, reason: reason || 'Откат из панели режима' }); onChanged(); onClose() } catch { /* shown */ }
  }
  return html`<form class="popover mode-switcher" ref=${ref} role="dialog" aria-label="Быстрая смена режима" onSubmit=${apply}>
    <h2>Режим защиты</h2>
    <${Segmented} label="Режим" value=${choice} disabled=${!control || m.busy} onChange=${setChoice} options=${choices}/>
    <p class="muted small">${choices.find(c => c[0] === choice)?.[3]}</p>
    ${style === 'aliases' && html`<label class="field"><span class="field-label">Домен псевдонимов email</span>
      <input type="text" value=${domain} placeholder="example.invalid" disabled=${!control} onInput=${e => setDomain(e.currentTarget.value)}/></label>`}
    <label class="field"><span class="field-label">Срок действия</span>
      <select value=${ttl} disabled=${!control} onChange=${e => setTTL(Number(e.currentTarget.value))}>
        ${ttlOptions.map(([v, l]) => html`<option value=${v}>${l}</option>`)}
      </select>
      ${ttl > 0 && html`<small class="muted">По истечении вернётся текущий режим: ${modeLabel(status.mode, status.mask_style)}.</small>`}</label>
    <${ReasonField} value=${reason} onChange=${setReason}/>
    <${ErrorNotice} error=${m.error}/>
    <div class="row-actions">
      <button type="submit" class="btn primary" disabled=${!control || m.busy}>Применить</button>
      <button type="button" class="btn" onClick=${onClose}>Отмена</button>
      <span class="spacer"></span>
      <a class="link small" href=${href(['policy'])} onClick=${onClose}>Политика и режимы →</a>
    </div>
    ${previous && can('policy.rollback') && html`<div class="rollback-line">
      <span class="muted small">Предыдущая ревизия #${previous.rev} · ${formatStamp(previous.created_at)}${previous.actor ? ' · ' + previous.actor : ''}</span>
      ${confirmRollback ? html`<button type="button" class="btn small danger" disabled=${m.busy} onClick=${rollback}>Откатить к #${previous.rev}?</button>`
        : html`<button type="button" class="btn small" onClick=${() => setConfirmRollback(true)}>Откатить</button>`}
    </div>`}
    ${!control && html`<p class="muted small">Для смены режима нужен доступ edit.</p>`}
  </form>`
}

export function GlobalModeBar({ status, onChanged }) {
  const [open, setOpen] = useState(false)
  const now = useNow(1000, !!status?.mode_expires_at)
  if (!status || !status.mode) return null
  const tone = modeTone(status.mode, status.mask_style)
  const updates = status.rulesets_updates_available || 0
  return html`<div class="modebar">
    <button type="button" class=${'mode-pill tone-' + tone} aria-expanded=${open} onClick=${() => setOpen(!open)}
      title="Текущий режим защиты. Нажмите, чтобы сменить">
      <span class="dot"></span><strong>${modeLabel(status.mode, status.mask_style)}</strong>
      ${status.mode_expires_at && html`<span class="ttl" title=${'До ' + formatStamp(status.mode_expires_at)}>◷ ${formatLeft(status.mode_expires_at, now)}</span>`}
    </button>
    ${status.active_profile_name && html`<a class="chip profile" href=${href(['policy'])} title="Активный профиль">${status.active_profile_name}</a>`}
    ${status.policy_revision != null && status.policy_revision !== '' && html`<a class="chip mono" href=${href(['policy'], { section: 'revisions' })} title="Ревизия политики">rev #${status.policy_revision}</a>`}
    ${updates > 0 && html`<a class="chip update" href=${href(['rulesets'])} title="Доступны обновления наборов правил"><span class="update-dot"></span>${updates}</a>`}
    ${open && html`<${Switcher} status=${status} onClose=${() => setOpen(false)} onChanged=${onChanged}/>`}
  </div>`
}
