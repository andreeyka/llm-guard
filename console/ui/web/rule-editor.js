// Rule editor: a form over the rule YAML schema, a raw YAML tab, a live
// sandbox and a replay of recent journal requests. The server compiles every
// draft against the whole catalog; nothing is applied until "Save".
import { useEffect, useState } from './vendor/preact-htm.js'
import { api, html, href, useFetch, sendJSON, stored, store, formatCount, ReasonField, Notice, Loading } from './lib.js'
import { PromoteDialog } from './rule-promote.js'

// --- Labels -----------------------------------------------------------------

const categoryLabels = { PII: 'Персональные данные', SECRETS: 'Секреты' }
const actionLabels = { enforce: 'Включено: маскировать', observe: 'Наблюдение: находить, но не маскировать', disabled: 'Отключено' }
const typeLabels = {
  email: 'Email', email_local_part: 'Имя ящика email', phone: 'Телефон', person_name: 'ФИО', address: 'Адрес',
  date_of_birth: 'Дата рождения', national_id: 'Личный номер (СНИЛС, SSN…)', tax_id: 'Налоговый номер (ИНН…)',
  business_registration_id: 'Рег. номер организации (ОГРН…)', passport: 'Паспорт', bank_card: 'Банковская карта',
  bank_account: 'Банковский счёт', iban: 'IBAN', bic: 'БИК / BIC', card_security_code: 'CVV / CVC', ip_address: 'IP-адрес',
  ip_network: 'IP-сеть', username: 'Имя пользователя', port: 'Порт', path_segment: 'Часть пути', asset_id: 'Идентификатор объекта',
  equipment_name: 'Имя оборудования', domain_name: 'Домен', secret: 'Секрет',
}
const boundaryLabels = {
  '': 'Без проверки', word: 'Границы слова с обеих сторон', digits: 'Нет соседних цифр', alnum: 'Нет соседних букв и цифр',
  phone: 'Телефон: номер не продолжается', address: 'Граница слова только слева', ip: 'IP: не продолжается словом или точкой',
  identifier: 'Нет соседних букв, цифр, «_» и «-»', dns: 'Целое DNS-имя', user_host: 'Целая конструкция user@host',
}
const specificityLabels = { '': 'По порядку каталога', 'explicit-context': 'Предпочитать при явном контексте' }
const keywordLabels = { both: 'Граница с обеих сторон', leading: 'Только слева', trailing: 'Только справа', none: 'Без границ' }
const flagLabels = { IGNORECASE: 'Без учёта регистра', MULTILINE: '^ и $ по строкам' }
const checkLabels = {
  luhn: 'Контрольная сумма Луна', snils: 'Контрольная сумма СНИЛС', inn_person: 'ИНН физлица (12 цифр)', inn_org: 'ИНН организации (10 цифр)',
  ogrn: 'Контрольная сумма ОГРН', ogrnip: 'Контрольная сумма ОГРНИП', iban_mod97: 'IBAN: MOD-97', email_ascii: 'Email: синтаксис ASCII',
  payment_card: 'Карта: BIN, длина, Луна', ip_v4: 'Канонический IPv4', ip_v6: 'Синтаксис IPv6', user_host_dns: 'user@host: DNS-имя',
  user_host_ipv4: 'user@host: IPv4', user_host_ipv6: 'user@host: IPv6 в скобках', email_personal: 'Email личный, не служебный',
  name_with_patronymic: 'ФИО с отчеством', fio_initials: 'Инициалы без служебных слов', dni: 'Контрольная буква DNI',
  ssn: 'SSN: область, группа, номер', social_security: 'Номер соцстрахования', phone_formatted_ten_digit: 'Телефон: 10 цифр с разделителями',
  phone_e164: 'Телефон: лимит E.164', mixed_chars: 'Есть и буквы, и цифры', not_fqcn: 'Не имя класса (a.b.C)',
  exclude_anthropic: 'Не токен Anthropic', exclude_numeric_url_password: 'Пароль в URL — не порт', exclude_secret_reference: 'Не ссылка на переменную',
  ascii_letter_lead: 'Перед совпадением нет латинской буквы', exclude_function_call: 'Не вызов функции', entropy_token_boundaries: 'Токен целиком, не data: URL',
  unicode_word_lead: 'Граница слова перед', unicode_word_end: 'Граница слова после', unicode_value_end: 'Граница слова после значения',
  curl_word_prefix: 'Префикс команды curl', context_phrase_lead: 'Фраза-контекст с начала', cli_argument_lead: 'Аргумент командной строки',
  azure_storage_account_key: 'Ключ Azure Storage', azure_storage_account_sas: 'Подпись SAS Azure', assignment_value: 'Hex-значение присваивания',
  quoted_base64_continuation: 'Продолжение Base64 в кавычках',
}
const checkGroups = [['value', 'Проверка значения'], ['context', 'Контекст и границы'], ['recover', 'Восстановление значения']]

const problemLabels = {
  invalid_yaml: 'YAML не разобран', invalid_version: 'Неподдерживаемая версия', invalid_rule: 'Неизвестное поле или неверное значение',
  invalid_regex: 'Ошибка в регулярном выражении', unknown_regex_flag: 'Неизвестный флаг', unknown_validator: 'Неизвестная или неверно настроенная проверка',
  invalid_mask_group: 'Неверная группа захвата', invalid_layout: 'Неверная схема маскирования', duplicate_rule: 'Правило с таким ID уже есть',
  missing_rule: 'Переопределено правило, которого нет в каталоге', example_failed: 'Пример не совпал с поведением правила',
  console_changed: 'Файл консоли изменён на диске: сначала перечитайте правила', invalid_file: 'Файл не разобран',
  exists: 'Правило с таким ID уже есть', rename: 'ID существующего правила менять нельзя',
  unknown: 'Правила нет в текущем каталоге', not_console: 'В консоли это правило не менялось', catalog: 'Каталог не собирается',
  invalid_scope: 'Неверный шаблон области действия',
  scan: 'Образец не уложился в бюджет проверки',
}
const fieldLabels = {
  id: 'ID', title: 'Название', description: 'Описание', tags: 'Теги', examples: 'Примеры', category: 'Категория', action: 'Состояние', pattern: 'Шаблон', flags: 'Флаги', boundary: 'Граница',
  scope: 'Где действует', 'scope.endpoints': 'Эндпоинты', 'scope.paths': 'Проверять поля', 'scope.exclude_paths': 'Пропускать поля',
  field: 'Что читает', 'field.keys': 'Ключи', 'field.structure': 'Структура',
  layout: 'Маскирование', context: 'Группа контекста', specificity: 'Приоритет', keywords: 'Ключевые слова', negative_keywords: 'Стоп-слова в тексте',
  min_length: 'Мин. длина', min_entropy: 'Мин. энтропия', max_input_runes: 'Макс. длина поля', banlist: 'Запрещённые значения',
  stopwords: 'Стоп-слова в значении', allowlist: 'Разрешённые значения', context_dampeners: 'Гасящие слова рядом', checks: 'Проверки',
}

const label = (map, id, fallback) => map[id] ?? fallback ?? id

// --- Templates for a new rule ----------------------------------------------

const hideAll = type => ({ value: '$match', parts: [{ hide: { capture: '$value', type } }] })
const templates = [
  { id: 'token', label: 'Токен с префиксом', sample: 'deploy with key acme_live_9fJ2kQ7xLm4Rt8Vb1Nc6Zp3Wy5Hd0Gs2 now',
    rule: { id: 'acme_api_token', category: 'SECRETS', action: 'enforce', pattern: 'acme_live_[A-Za-z0-9]{32}', layout: hideAll('secret'), min_entropy: 3 } },
  { id: 'assignment', label: 'Секрет после ключевого слова', sample: 'export ACME_TOKEN="Zr8sQ1vT6yUo3pLk9mNb"',
    rule: { id: 'acme_token_assignment', category: 'SECRETS', action: 'enforce',
      pattern: '(?:acme_token|acme_secret)\\s*[:=]\\s*["\']?(?P<value>[A-Za-z0-9_\\-]{16,})', flags: ['IGNORECASE'],
      layout: { value: 'value', parts: [{ hide: { capture: '$value', type: 'secret' } }] }, min_entropy: 3,
      keywords: [{ value: 'acme_token', boundary: 'none' }, { value: 'acme_secret', boundary: 'none' }] } },
  { id: 'identifier', label: 'Идентификатор (PII)', sample: 'Заявка INV-004512 от клиента',
    rule: { id: 'inventory_number', category: 'PII', action: 'enforce', pattern: 'INV-[0-9]{6}', boundary: 'word', layout: hideAll('asset_id') } },
  { id: 'checksum', label: 'Номер с контрольной суммой', sample: 'card 4111 1111 1111 1111, order 1234 5678 9012 3456',
    rule: { id: 'corporate_card', category: 'PII', action: 'enforce', pattern: '[0-9]{4}(?: ?[0-9]{4}){3}', boundary: 'digits', layout: hideAll('bank_card'), checks: ['luhn'] } },
  { id: 'field', label: 'Значение поля по ключу', sample: 'ivan.petrov',
    rule: { id: 'customer_login_field', category: 'PII', action: 'enforce', field: { keys: ['customer_login'] }, pattern: '[a-z0-9_.-]{2,64}', layout: hideAll('username') } },
  { id: 'blank', label: 'Пустое правило', sample: '',
    rule: { id: '', category: 'PII', action: 'enforce', pattern: '', layout: hideAll('asset_id') } },
]

// --- Model helpers ----------------------------------------------------------

// assoc returns a copy of obj with path set to value (undefined removes the key).
function assoc(obj, path, value) {
  const [key, ...rest] = path
  const base = Array.isArray(obj) ? [...obj] : { ...(obj || {}) }
  const next = rest.length ? assoc(base[key], rest, value) : value
  if (next === undefined && !Array.isArray(base)) delete base[key]
  else base[key] = next
  return base
}

// clean drops what YAML omits: empty strings, lists and maps, false and zero.
function clean(v) {
  if (Array.isArray(v)) return v.map(clean).filter(x => x !== undefined)
  if (v && typeof v === 'object') {
    const out = {}
    for (const [k, x] of Object.entries(v)) {
      const c = clean(x)
      const empty = c === undefined || c === '' || c === false || c === null || (Array.isArray(c) && !c.length) ||
        (typeof c === 'object' && !Array.isArray(c) && !Object.keys(c).length && k !== 'layout') || (c === 0 && k !== 'min_width' && k !== 'max_width')
      if (!empty) out[k] = c
    }
    return out
  }
  return v
}

const idPattern = /^[A-Za-z0-9_.-]+$/
const errAt = (err, prefix) => !!err?.field && (err.field === prefix || err.field.startsWith(prefix + '.') || err.field.startsWith(prefix + '['))
const fieldName = path => {
  if (!path) return ''
  const scoped = path.split('[')[0]
  if (scoped.startsWith('scope.') && fieldLabels[scoped]) return `${fieldLabels[scoped]} (${path})`
  const top = path.split(/[.[]/)[0]
  return fieldLabels[top] ? `${fieldLabels[top]}${path !== top ? ` (${path})` : ''}` : path
}

// --- Small controls ---------------------------------------------------------

function Field({ label: text, hint, err, wide, children }) {
  return html`<label class=${'field' + (wide ? ' wide' : '') + (err ? ' invalid' : '')}>
    <span class="field-label">${text}</span>${children}${hint && html`<small class="muted">${hint}</small>`}</label>`
}

function Select({ value, options, onChange, title }) {
  return html`<select value=${value ?? ''} title=${title} onChange=${e => onChange(e.target.value)}>
    ${options.map(([id, text, tip]) => html`<option value=${id} title=${tip}>${text}</option>`)}</select>`
}

function NumberInput({ value, onChange, step = 1, min = 0, placeholder }) {
  return html`<input type="number" min=${min} step=${step} placeholder=${placeholder} value=${value ?? ''}
    onInput=${e => onChange(e.target.value === '' ? undefined : Number(e.target.value))}/>`
}

// Lines edits a list of strings, one per line, keeping blank lines while typing.
function Lines({ value = [], onChange, placeholder, rows = 3 }) {
  const parse = t => t.split('\n').map(s => s.replace(/\r$/, '')).filter(s => s.trim() !== '')
  const joined = value.join('\n')
  const [text, setText] = useState(joined)
  useEffect(() => { if (parse(text).join('\n') !== joined) setText(joined) }, [joined])
  return html`<textarea class="mono" rows=${rows} placeholder=${placeholder} value=${text}
    onInput=${e => { setText(e.target.value); onChange(parse(e.target.value)) }}></textarea>`
}

// Tags edits a list of tags as one line of text, keeping what is being typed.
function Tags({ value = [], onChange }) {
  const parse = t => [...new Set(t.split(/[\s,]+/).map(x => x.trim().toLowerCase()).filter(Boolean))]
  const joined = value.join(' ')
  const [text, setText] = useState(joined)
  useEffect(() => { if (parse(text).join(' ') !== joined) setText(joined) }, [joined])
  return html`<input class="mono" value=${text} placeholder="cloud payments" onInput=${e => { setText(e.target.value); onChange(parse(e.target.value)) }}/>`
}

function Section({ title, hint, open = true, err, children }) {
  return html`<details class=${'form-section' + (err ? ' invalid' : '')} open=${open || err}>
    <summary><span>${title}</span>${hint && html`<span class="muted small">${hint}</span>`}</summary>
    <div class="form-grid">${children}</div></details>`
}

// --- Form sections ----------------------------------------------------------

const readHints = {
  text: 'Ищет совпадения внутри любого текста запроса.',
  keys: 'Проверяет значение поля в аргументах инструмента целиком: шаблон должен совпасть со всем значением. Песочница и примеры читают образец как значение первого ключа.',
  structure: 'Читает числа из аргументов инструмента, собранные в одну строку, например «55.75, 37.61». Замена — всегда вымышленные числа той же формы.',
}

// FieldRule chooses what a rule reads: any text, one whole value by the
// member that holds it, or a structure the proxy assembles from JSON numbers.
function FieldRule({ field, schema, err, set }) {
  const kind = field?.structure !== undefined ? 'structure' : field?.keys !== undefined ? 'keys' : 'text'
  const choose = next => next !== kind &&
    set(['field'], next === 'text' ? undefined : next === 'keys' ? { keys: [] } : { structure: schema.structures[0]?.id })
  return html`
    <div class=${'field wide' + (errAt(err, 'field') ? ' invalid' : '')}>
      <span class="field-label">Что читает правило</span>
      <div class="segmented" role="group" aria-label="Что читает правило">
        <button type="button" aria-pressed=${kind === 'text'} onClick=${() => choose('text')}>Текст</button>
        <button type="button" aria-pressed=${kind === 'keys'} onClick=${() => choose('keys')}>Значение по ключу</button>
        <button type="button" aria-pressed=${kind === 'structure'} onClick=${() => choose('structure')}>Структура из чисел</button>
      </div>
      <small class="muted">${readHints[kind]}</small>
    </div>
    ${kind === 'keys' && html`<${Field} label=${fieldLabels['field.keys']} wide err=${errAt(err, 'field.keys')}
      hint="Имена полей JSON, по одному на строку; регистр не важен. Значение в массиве относится к полю, которое держит массив.">
      <${Lines} value=${field.keys} onChange=${v => set(['field', 'keys'], v)} placeholder=${'user\nlogin'} rows=${4}/><//>`}
    ${kind === 'structure' && html`<${Field} label=${fieldLabels['field.structure']} err=${errAt(err, 'field.structure')}>
      <${Select} value=${field.structure} options=${schema.structures.map(o => [o.id, o.id, o.description])} onChange=${v => set(['field', 'structure'], v)}/><//>`}`
}

function captureOptions(captures, extra) {
  return [...extra, ...captures.filter(c => !extra.some(([id]) => id === c)).map(c => [c, c])]
}

function LayoutEditor({ layout = {}, category, schema, captures, err, set }) {
  const types = schema.types.filter(t => t.category === category).map(t => [t.id, label(typeLabels, t.id), t.description])
  const structured = !!layout.format
  const parts = layout.parts || []
  const setPart = (i, part) => set(['layout', 'parts'], parts.map((p, j) => j === i ? part : p))
  const move = (i, d) => { const p = [...parts]; [p[i], p[i + d]] = [p[i + d], p[i]]; set(['layout', 'parts'], p) }
  const kind = p => p.hide ? 'hide' : p.literal !== undefined ? 'literal' : p.keep_capture ? 'keep' : 'hide'
  const fresh = k => k === 'hide' ? { hide: { capture: '$value', type: types[0]?.[0] } } : k === 'literal' ? { literal: '' } : { keep_capture: { capture: captures[0] || '', chars: '-' } }
  const valueOptions = captureOptions(captures, [['$match', '$match — всё совпадение']])
  const hideOptions = captureOptions(captures, [['$value', '$value — значение'], ['$match', '$match — всё совпадение']])
  return html`
    <div class="field wide">
      <span class="field-label">Как маскировать</span>
      <div class="segmented">
        <button type="button" aria-pressed=${!structured} onClick=${() => structured && set(['layout'], { value: layout.value || '$match', parts: [fresh('hide')] })}>Части</button>
        <button type="button" aria-pressed=${structured} onClick=${() => !structured && set(['layout'], { value: layout.value || '$match', format: Object.keys(schema.formats)[0], fields: {} })}>Структурный формат</button>
      </div>
      <small class="muted">${structured ? 'Значение разбирается грамматикой формата, каждое поле скрывается своим типом.' : 'Значение собирается из частей: скрытых групп и видимого текста между ними.'}</small>
    </div>
    <${Field} label="Значение" hint="Группа, которую проверяют фильтры и проверки" err=${errAt(err, 'layout.value')}>
      <${Select} value=${layout.value || '$match'} options=${valueOptions} onChange=${v => set(['layout', 'value'], v)}/>
    <//>
    ${structured ? html`
      <${Field} label="Формат" err=${errAt(err, 'layout.format')}>
        <${Select} value=${layout.format} options=${Object.keys(schema.formats).map(f => [f, f])} onChange=${v => set(['layout'], { ...layout, format: v, fields: {} })}/>
      <//>
      <${Field} label="Тип по умолчанию" hint="Для частей формата без своего типа" err=${errAt(err, 'layout.fallback_type')}>
        <${Select} value=${layout.fallback_type || ''} options=${[['', '—'], ...types]} onChange=${v => set(['layout', 'fallback_type'], v || undefined)}/>
      <//>
      <div class=${'field wide' + (errAt(err, 'layout.fields') ? ' invalid' : '')}>
        <span class="field-label">Поля формата</span>
        <div class="kv-rows">${(schema.formats[layout.format] || []).filter(r => r !== 'query.*').map(role => html`
          <div class="kv-row"><code>${role}</code>
            <${Select} value=${layout.fields?.[role]?.type || ''} options=${[['', 'не скрывать'], ...types]}
              onChange=${v => set(['layout', 'fields', role], v ? { ...(layout.fields?.[role] || {}), type: v } : undefined)}/></div>`)}
        </div>
        ${(schema.formats[layout.format] || []).includes('query.*') && html`<small class="muted">Параметры запроса (<code>query.ключ</code>) задаются во вкладке YAML.</small>`}
      </div>` : html`
      <div class=${'field wide' + (errAt(err, 'layout.parts') ? ' invalid' : '')}>
        <span class="field-label">Части</span>
        <ol class="parts">${parts.map((p, i) => {
          const k = kind(p)
          return html`<li class=${'part-row' + (errAt(err, `layout.parts[${i}]`) ? ' invalid' : '')}>
            <${Select} value=${k} options=${[['hide', 'Скрыть'], ['literal', 'Текст'], ['keep', 'Оставить символы']]} onChange=${v => setPart(i, fresh(v))}/>
            ${k === 'hide' && html`
              <${Select} value=${p.hide.capture} options=${hideOptions} title="Группа" onChange=${v => setPart(i, { hide: { ...p.hide, capture: v } })}/>
              <span class="muted">как</span>
              <${Select} value=${p.hide.type} options=${types} title="Тип" onChange=${v => setPart(i, { hide: { ...p.hide, type: v } })}/>`}
            ${k === 'literal' && html`<input class="mono" placeholder="например @" value=${p.literal} onInput=${e => setPart(i, { literal: e.target.value })}/>`}
            ${k === 'keep' && html`
              <${Select} value=${p.keep_capture.capture} options=${captureOptions(captures, [])} title="Группа" onChange=${v => setPart(i, { keep_capture: { ...p.keep_capture, capture: v } })}/>
              <input class="mono short" placeholder="-./" title="Символы, которые остаются видимыми" value=${p.keep_capture.chars}
                onInput=${e => setPart(i, { keep_capture: { ...p.keep_capture, chars: e.target.value } })}/>`}
            <span class="spacer"></span>
            <button type="button" class="icon" disabled=${i === 0} onClick=${() => move(i, -1)} aria-label="Выше">↑</button>
            <button type="button" class="icon" disabled=${i === parts.length - 1} onClick=${() => move(i, 1)} aria-label="Ниже">↓</button>
            <button type="button" class="icon" onClick=${() => set(['layout', 'parts'], parts.filter((_, j) => j !== i))} aria-label="Удалить часть">✕</button>
          </li>`
        })}</ol>
        <div class="row-actions">
          <button type="button" class="btn small" onClick=${() => set(['layout', 'parts'], [...parts, fresh('hide')])}>+ Скрыть группу</button>
          <button type="button" class="btn small" onClick=${() => set(['layout', 'parts'], [...parts, fresh('literal')])}>+ Текст</button>
          <button type="button" class="btn small" onClick=${() => set(['layout'], { ...hideAll(types[0]?.[0]), value: '$match' })}>Скрыть всё совпадение</button>
        </div>
      </div>
      <label class="check wide" title="Между скрытыми частями должны стоять заданные тексты; нужно не меньше двух скрытых частей">
        <input type="checkbox" checked=${!!layout.opaque_tokens} onChange=${e => set(['layout', 'opaque_tokens'], e.target.checked || undefined)}/>
        Строгая структура: узнавать значение и после частичной маскировки</label>`}`
}

function Keywords({ value = [], set, schema }) {
  const opts = schema.keyword_boundaries.map(o => [o.id, label(keywordLabels, o.id), o.description])
  return html`<div class="kv-rows">
    ${value.map((k, i) => html`<div class="kv-row">
      <input class="mono" value=${k.value} placeholder="token" onInput=${e => set(value.map((x, j) => j === i ? { ...x, value: e.target.value } : x))}/>
      <${Select} value=${k.boundary} options=${opts} onChange=${v => set(value.map((x, j) => j === i ? { ...x, boundary: v } : x))}/>
      <button type="button" class="icon" onClick=${() => set(value.filter((_, j) => j !== i))} aria-label="Удалить">✕</button></div>`)}
    <div><button type="button" class="btn small" onClick=${() => set([...value, { value: '', boundary: 'both' }])}>+ Слово</button></div>
  </div>`
}

function Checks({ value = [], set, schema, err }) {
  const has = id => value.some(c => c === id || (typeof c === 'object' && id in c))
  const toggle = (id, on) => set(on ? [...value, id === 'assignment_value' ? { assignment_value: { min_width: 32, max_width: 64 } } : id]
    : value.filter(c => !(c === id || (typeof c === 'object' && id in c))))
  const assignment = value.find(c => typeof c === 'object' && c.assignment_value)?.assignment_value
  const setWidth = (k, n) => set(value.map(c => typeof c === 'object' && c.assignment_value ? { assignment_value: { ...c.assignment_value, [k]: n } } : c))
  return checkGroups.map(([group, title]) => html`<div class=${'field wide' + (err ? ' invalid' : '')}>
    <span class="field-label">${title}</span>
    <div class="check-grid">${schema.checks.filter(c => c.group === group).map(c => html`
      <label class="check" title=${c.description}><input type="checkbox" checked=${has(c.id)} onChange=${e => toggle(c.id, e.target.checked)}/>
        <span>${label(checkLabels, c.id)} <code class="muted">${c.id}</code></span></label>`)}
    </div>
    ${group === 'recover' && assignment && html`<div class="kv-row">
      <span class="muted">Ширина hex-значения</span>
      <${NumberInput} value=${assignment.min_width} min="32" onChange=${n => setWidth('min_width', n)}/>
      <span class="muted">–</span>
      <${NumberInput} value=${assignment.max_width} min="32" onChange=${n => setWidth('max_width', n)}/></div>`}
  </div>`)
}

function RuleForm({ model, set, schema, captures, err, isNew }) {
  const opts = (list, labels) => list.map(o => [o.id, label(labels, o.id, o.description), o.description])
  const known = new Set(Object.keys(fieldLabels))
  const unknown = Object.keys(model).filter(k => !known.has(k))
  const yamlOnly = [...unknown, ...(model.layout?.fallback_values ? ['layout.fallback_values'] : []),
    ...Object.entries(model.layout?.fields || {}).filter(([k, f]) => k.startsWith('query.') || f.allow).map(([k]) => 'layout.fields.' + k)]
  return html`<div class="rule-form">
    ${yamlOnly.length > 0 && html`<${Notice}>Эти поля редактируются только во вкладке YAML и сохранятся как есть: ${yamlOnly.map(k => html`<code>${k}</code> `)}<//>`}
    <${Section} title="Основное" err=${['id', 'category', 'action', 'title', 'description', 'tags'].some(k => errAt(err, k))}>
      <${Field} label="ID" hint=${isNew ? 'Латиница, цифры, «_», «-», «.». Потом не меняется.' : 'ID существующего правила не меняется'} err=${errAt(err, 'id') || (model.id && !idPattern.test(model.id))}>
        <input class="mono" value=${model.id || ''} disabled=${!isNew} placeholder="my_rule" onInput=${e => set(['id'], e.target.value.trim())}/>
      <//>
      <${Field} label="Категория" err=${errAt(err, 'category')}>
        <${Select} value=${model.category} options=${opts(schema.categories, categoryLabels)} onChange=${v => set(['category'], v)}/>
      <//>
      <${Field} label="Состояние" err=${errAt(err, 'action')} hint=${model.action === 'disabled' ? 'Правило сохранится, но не будет применяться' : model.action === 'observe' ? 'Находки пишутся в журнал, запрос уходит без изменений' : ''}>
        <${Select} value=${model.action} options=${opts(schema.actions, actionLabels)} onChange=${v => set(['action'], v)}/>
      <//>
      <${Field} label="Название" hint="Коротко для людей: что ловит правило" err=${errAt(err, 'title')}>
        <input value=${model.title || ''} maxlength="120" placeholder="Ключ API ACME" onInput=${e => set(['title'], e.target.value || undefined)}/>
      <//>
      <${Field} label="Теги" hint="Через пробел или запятую: латиница в нижнем регистре, цифры, «-», «_»" err=${errAt(err, 'tags')}>
        <${Tags} value=${model.tags} onChange=${v => set(['tags'], v)}/>
      <//>
      <${Field} label="Описание" wide hint="Зачем правило и что оно намеренно пропускает" err=${errAt(err, 'description')}>
        <textarea rows="2" value=${model.description || ''} onInput=${e => set(['description'], e.target.value || undefined)}></textarea>
      <//>
    <//>
    <${Section} title="Где действует" hint="Эндпоинты и поля запроса" open=${!!model.scope} err=${errAt(err, 'scope')}>
      <p class="field wide muted small">По одному шаблону на строку. Пустые списки разрешают все эндпоинты и поля. Песочница и примеры проверяют текст без учёта этих ограничений.</p>
      <${Field} label=${fieldLabels['scope.endpoints']} wide hint="Укажите ID из журнала. * заменяет любое число символов." err=${errAt(err, 'scope.endpoints')}>
        <${Lines} value=${Array.isArray(model.scope?.endpoints) ? model.scope.endpoints : []} onChange=${v => set(['scope', 'endpoints'], v)} placeholder="openai-*" rows=${2}/><//>
      <details class="field wide muted small"><summary>Известные ID эндпоинтов</summary>
        <p class="mono">${schema.endpoints.join(', ')}</p></details>
      <${Field} label=${fieldLabels['scope.paths']} hint="Например, /messages/*/content включает /messages/0/content. ** заменяет любое число сегментов пути." err=${errAt(err, 'scope.paths')}>
        <${Lines} value=${Array.isArray(model.scope?.paths) ? model.scope.paths : []} onChange=${v => set(['scope', 'paths'], v)} placeholder=${'/input/**\n/messages/*/content'}/><//>
      <${Field} label=${fieldLabels['scope.exclude_paths']} hint="Исключения имеют приоритет над списком проверяемых полей." err=${errAt(err, 'scope.exclude_paths')}>
        <${Lines} value=${Array.isArray(model.scope?.exclude_paths) ? model.scope.exclude_paths : []} onChange=${v => set(['scope', 'exclude_paths'], v)} placeholder=${'/tools/**\n/input/*/output/**'}/><//>
    <//>
    <${Section} title="Что читает" hint="Текст, значение по ключу или структура из чисел" open=${!!model.field} err=${errAt(err, 'field')}>
      <${FieldRule} field=${model.field} schema=${schema} err=${err} set=${set}/>
    <//>
    <${Section} title="Шаблон" hint="Регулярное выражение Go (RE2)" err=${['pattern', 'flags', 'boundary'].some(k => errAt(err, k))}>
      <${Field} label="Регулярное выражение" wide err=${errAt(err, 'pattern')}
        hint=${captures.length ? html`Именованные группы: ${captures.map(c => html`<code class="cap">${c}</code> `)}` : 'Именованные группы (?P<имя>…) можно скрывать по отдельности'}>
        <textarea class="mono" rows="3" spellcheck="false" value=${model.pattern || ''} onInput=${e => set(['pattern'], e.target.value)}></textarea>
      <//>
      <div class="field">
        <span class="field-label">Флаги</span>
        ${schema.flags.map(f => html`<label class="check" title=${f.description}>
          <input type="checkbox" checked=${(model.flags || []).includes(f.id)}
            onChange=${e => set(['flags'], e.target.checked ? [...(model.flags || []), f.id] : (model.flags || []).filter(x => x !== f.id))}/>${label(flagLabels, f.id)}</label>`)}
      </div>
      <${Field} label="Граница" err=${errAt(err, 'boundary')} hint="Что должно стоять вокруг совпадения">
        <${Select} value=${model.boundary || ''} options=${opts(schema.boundaries, boundaryLabels)} onChange=${v => set(['boundary'], v || undefined)}/>
      <//>
    <//>
    <${Section} title="Маскирование" hint="Что именно скрыть и каким типом" err=${errAt(err, 'layout')}>
      <${LayoutEditor} layout=${model.layout} category=${model.category} schema=${schema} captures=${captures} err=${err} set=${set}/>
    <//>
    <${Section} title="Фильтры значения" hint="Отсекают ложные срабатывания" open=${false}
      err=${['min_length', 'min_entropy', 'max_input_runes', 'banlist', 'stopwords', 'allowlist'].some(k => errAt(err, k))}>
      <${Field} label="Мин. длина значения" hint="В символах" err=${errAt(err, 'min_length')}><${NumberInput} value=${model.min_length} onChange=${n => set(['min_length'], n)}/><//>
      <${Field} label="Мин. энтропия" hint="Шеннон, бит на символ; для секретов обычно 3" err=${errAt(err, 'min_entropy')}><${NumberInput} step="0.1" value=${model.min_entropy} onChange=${n => set(['min_entropy'], n)}/><//>
      <${Field} label="Макс. длина поля" hint="Правило пропускает поля длиннее, в символах" err=${errAt(err, 'max_input_runes')}><${NumberInput} value=${model.max_input_runes} onChange=${n => set(['max_input_runes'], n)}/><//>
      <${Field} label="Запрещённые значения" hint="Точные значения, которые не маскировать (тестовые номера)" err=${errAt(err, 'banlist')}>
        <${Lines} value=${model.banlist} onChange=${v => set(['banlist'], v)} placeholder="4111111111111111"/><//>
      <${Field} label="Стоп-слова в значении" hint="Значение с таким словом пропускается" err=${errAt(err, 'stopwords')}>
        <${Lines} value=${model.stopwords} onChange=${v => set(['stopwords'], v)} placeholder="example"/><//>
      <${Field} label="Разрешённые значения" hint="Регулярные выражения; совпавшее значение пропускается" err=${errAt(err, 'allowlist')}>
        <${Lines} value=${model.allowlist} onChange=${v => set(['allowlist'], v)} placeholder="^test_"/><//>
    <//>
    <${Section} title="Контекст" hint="Когда правило вообще запускать" open=${false}
      err=${['keywords', 'negative_keywords', 'context_dampeners', 'context', 'specificity'].some(k => errAt(err, k))}>
      <div class=${'field wide' + (errAt(err, 'keywords') ? ' invalid' : '')}>
        <span class="field-label">Ключевые слова</span>
        <${Keywords} value=${model.keywords} schema=${schema} set=${v => set(['keywords'], v)}/>
        <small class="muted">Если заданы, правило запускается только для полей, где есть хотя бы одно из слов.</small>
      </div>
      <${Field} label="Стоп-слова в тексте" hint="Поле с таким словом правило пропускает целиком" err=${errAt(err, 'negative_keywords')}>
        <${Lines} value=${model.negative_keywords} onChange=${v => set(['negative_keywords'], v)} placeholder="example"/><//>
      <${Field} label="Гасящие слова рядом" hint="В пределах 100 символов вокруг совпадения" err=${errAt(err, 'context_dampeners')}>
        <${Lines} value=${model.context_dampeners} onChange=${v => set(['context_dampeners'], v)} placeholder="sample"/><//>
      <${Field} label="Группа контекста" hint="Часть совпадения, вокруг которой ищутся гасящие слова" err=${errAt(err, 'context')}>
        <${Select} value=${model.context || ''} options=${[['', 'Всё совпадение'], ...captureOptions(captures, [])]} onChange=${v => set(['context'], v || undefined)}/><//>
      <${Field} label="Приоритет при пересечении" err=${errAt(err, 'specificity')}>
        <${Select} value=${model.specificity || ''} options=${opts(schema.specificity, specificityLabels)} onChange=${v => set(['specificity'], v || undefined)}/><//>
    <//>
    <${Section} title="Примеры" hint="Проверяются при каждой загрузке каталога: правило с неверным примером не применится"
      open=${!!(model.examples?.match?.length || model.examples?.skip?.length)} err=${errAt(err, 'examples')}>
      <${Field} label="Должно находить" hint="По одному тексту на строку" err=${errAt(err, 'examples.match')}>
        <${Lines} value=${model.examples?.match} onChange=${v => set(['examples', 'match'], v)} placeholder="key acme_live_9fJ2kQ7xLm4Rt8Vb1Nc6Zp3Wy5Hd0Gs2"/><//>
      <${Field} label="Не должно находить" hint="Похожие тексты, которые правило пропускает" err=${errAt(err, 'examples.skip')}>
        <${Lines} value=${model.examples?.skip} onChange=${v => set(['examples', 'skip'], v)} placeholder="acme_live_example"/><//>
    <//>
    <${Section} title="Проверки" hint=${(model.checks || []).length ? `Выбрано: ${model.checks.length}` : 'Контрольные суммы и форматы'} open=${!!(model.checks || []).length} err=${errAt(err, 'checks')}>
      <${Checks} value=${model.checks} schema=${schema} err=${errAt(err, 'checks')} set=${v => set(['checks'], v)}/>
    <//>
  </div>`
}

// --- Sandbox and replay -----------------------------------------------------

function Sandbox({ ruleId, sample, setSample, draft, pending }) {
  const [view, setView] = useState('found')
  const segs = draft?.segments || []
  const mine = segs.filter(s => s.rule === ruleId).length
  const others = segs.filter(s => s.rule && s.rule !== ruleId).length
  return html`<section class="side-card">
    <header><h2>Песочница</h2>${pending && html`<span class="muted small loading">проверка…</span>`}</header>
    <textarea class="mono" rows="6" spellcheck="false" placeholder="Вставьте текст, на котором проверить правило" value=${sample} onInput=${e => setSample(e.target.value)}></textarea>
    ${sample && html`
      <div class="sandbox-bar">
        <span><span class="count">${mine}</span> это правило</span>
        <span class="muted">другие: ${others}</span>
        <span class="spacer"></span>
        <div class="segmented">
          <button type="button" aria-pressed=${view === 'found'} onClick=${() => setView('found')}>Находки</button>
          <button type="button" aria-pressed=${view === 'sent'} onClick=${() => setView('sent')}>Уйдёт провайдеру</button>
        </div>
      </div>
      <pre class="code sample">${segs.map(s => !s.rule ? s.text : view === 'sent'
        ? html`<span class="ph" title=${s.rule}>[dlp:${s.type}:…]</span>`
        : html`<mark class=${'hit ' + (s.rule === ruleId ? 'mine' : 'other')} title=${`${s.rule} · ${label(typeLabels, s.type)}`}>${s.text}</mark>`)}</pre>
      ${draft?.shadowed?.length > 0 && html`<div class="side-list warn"><h3>Перехвачено другими правилами</h3>
        ${draft.shadowed.map(m => html`<div><code>${m.text}</code> → ${m.by ? html`<code>${m.by}</code>` : 'не замаскировано: не прошло фильтры каталога'}</div>`)}</div>`}
      ${draft?.observed?.length > 0 && html`<div class="side-list info"><h3>Наблюдение: найдено, но не замаскировано</h3>
        ${draft.observed.map(m => html`<div><code>${m.text}</code> <span class="muted">${m.rule}${m.by ? `, всё равно скрыто: ${m.by}` : ', уйдёт как есть'}</span></div>`)}</div>`}
      ${draft?.lost?.length > 0 && html`<div class="side-list danger"><h3>Перестанет находиться</h3>
        ${draft.lost.map(m => html`<div><code>${m.text}</code> <span class="muted">было: ${m.rule}${m.by ? `, теперь: ${m.by}` : ''}</span></div>`)}</div>`}`}
  </section>`
}

function Example({ e }) {
  return html`<li><a class="mono" href=${href(['flows', e.flow])}>${e.flow.slice(0, 8)}</a> <span class="muted small">${e.path} · ${e.rule}</span>
    <div class="snippet">…${e.before}<mark>${e.text}</mark>${e.after}…</div></li>`
}

function Backtest({ source, replaces, disabled, originals }) {
  const [flows, setFlows] = useState('200')
  const [state, setState] = useState({})
  const run = () => {
    setState({ loading: true })
    sendJSON('POST', api('rule-drafts/backtest'), { source, replaces, flows: Number(flows) }).then(
      data => setState({ data, source }),
      e => setState({ error: e.data?.error ? label(problemLabels, e.data.error.kind, e.data.error.message) : e.message }))
  }
  const r = state.data
  return html`<section class="side-card">
    <header><h2>Прогон по журналу</h2></header>
    <p class="muted small">Исходные запросы последних обменов прогоняются через текущий каталог и через черновик. Ничего не отправляется и не сохраняется.</p>
    ${!originals ? html`<${Notice} tone="warn">Нужен <code>journal.store_originals: true</code>: без исходных запросов прогонять нечего.<//>` : html`
    <div class="sandbox-bar">
      <label class="inline">Обменов <select value=${flows} onChange=${e => setFlows(e.target.value)}>${['50', '200', '500'].map(n => html`<option value=${n}>${n}</option>`)}</select></label>
      <span class="spacer"></span>
      <button type="button" class="btn" disabled=${disabled || state.loading} onClick=${run}>${state.loading ? 'Проверяю…' : 'Проверить'}</button>
    </div>`}
    ${state.error && html`<${Notice} tone="danger">${state.error}<//>`}
    ${r && html`
      ${state.source !== source && html`<p class="muted small">Черновик изменился после прогона.</p>`}
      ${!r.available ? html`<${Notice}>В журнале нет исходных запросов для прогона.<//>` : html`
      <dl class="metrics compact">
        <div><dt>Обменов</dt><dd>${formatCount(r.flows)}</dd></div>
        <div><dt>Полей</dt><dd>${formatCount(r.fields)}</dd></div>
        <div><dt>Срабатываний правила</dt><dd>${formatCount(r.rule.before)} → <strong>${formatCount(r.rule.after)}</strong></dd></div>
        ${r.rule.observed > 0 && html`<div><dt>В наблюдении</dt><dd>${formatCount(r.rule.observed)}</dd></div>`}
      </dl>
      ${(r.skipped > 0 || r.partial) && html`<p class="muted small">${r.skipped > 0 ? `Пропущено обменов без полного запроса: ${formatCount(r.skipped)}. ` : ''}${r.partial ? 'Прогон остановлен по времени.' : ''}</p>`}
      ${r.others.length > 0 && html`<div class="side-list warn"><h3>Затронуты другие правила</h3>
        ${r.others.map(o => html`<div><code>${o.rule}</code> <span class="muted">${formatCount(o.before)} → ${formatCount(o.after)}</span></div>`)}</div>`}
      ${r.added.length > 0 && html`<div class="side-list"><h3>Новые срабатывания${r.added.length >= 25 ? ' (первые 25)' : ''}</h3><ul class="examples">${r.added.map(e => html`<${Example} e=${e}/>`)}</ul></div>`}
      ${r.gone.length > 0 && html`<div class="side-list danger"><h3>Пропавшие срабатывания${r.gone.length >= 25 ? ' (первые 25)' : ''}</h3><ul class="examples">${r.gone.map(e => html`<${Example} e=${e}/>`)}</ul></div>`}
      ${!r.added.length && !r.gone.length && html`<${Notice}>Срабатывания не изменились.<//>`}`}`}
  </section>`
}

// --- Editor page ------------------------------------------------------------

function ProblemBanner({ error, local }) {
  if (local) return html`<div class="notice danger" role="alert">${local}</div>`
  if (!error) return null
  return html`<div class="notice danger" role="alert"><strong>${label(problemLabels, error.kind, error.message)}</strong>
    ${error.field && html` в поле «${fieldName(error.field)}»`}${error.detail && html`: <code>${error.detail}</code>`}</div>`
}

function EditorBody({ schema, info, initial, initialSample, isNew, status, onMoved }) {
  const id = info?.id || ''
  const [model, setModel] = useState(initial)
  const [mode, setMode] = useState('form')
  const [yamlText, setYamlText] = useState('')
  const [sample, setSampleState] = useState(initialSample)
  const [draft, setDraft] = useState(null)
  const [pending, setPending] = useState(false)
  const [saving, setSaving] = useState(false)
  const [failure, setFailure] = useState(null)
  const [asking, setAsking] = useState(false)
  const [moving, setMoving] = useState(false)
  const [reason, setReason] = useState('')
  const set = (path, value) => setModel(m => assoc(m, path, value))
  const source = mode === 'yaml' ? yamlText : JSON.stringify(clean(model))
  const replaces = isNew ? '' : id
  const ruleId = mode === 'form' ? model.id : (draft?.model?.id || id)
  const [validatedSource, setValidatedSource] = useState(null)
  const [dirty, setDirty] = useState(isNew)
  const setSample = v => { setSampleState(v); store('llm-guard:rule-sample:' + (isNew ? '' : id), v) }

  // Every change is compiled on the server against the whole catalog.
  useEffect(() => {
    const ctl = new AbortController()
    setPending(true)
    const t = setTimeout(() => sendJSON('POST', api('rule-drafts'), { source, replaces, sample }, ctl.signal).then(
      d => {
        if (ctl.signal.aborted) return
        setDraft(d)
        setPending(false)
        setValidatedSource(source)
        setDirty(isNew || !d.yaml || d.yaml !== info?.yaml)
      },
      e => { if (!ctl.signal.aborted) { setPending(false); setFailure(e.message) } }), 350)
    return () => { clearTimeout(t); ctl.abort() }
  }, [source, sample])

  useEffect(() => {
    const warn = e => { if (dirty && !saving) { e.preventDefault(); e.returnValue = '' } }
    addEventListener('beforeunload', warn)
    return () => removeEventListener('beforeunload', warn)
  }, [dirty, saving])

  const toYAML = () => { setYamlText(draft?.yaml || source); setMode('yaml') }
  const toForm = () => {
    if (!draft?.model) { setFailure('YAML не разобран: исправьте его, чтобы вернуться к форме.'); return }
    setFailure(null)
    setModel(draft.model)
    setMode('form')
  }
  const localError = mode === 'form' && isNew && model.id && !idPattern.test(model.id) ? 'ID: только латиница, цифры, «_», «-» и «.».' : null
  const err = draft?.error
  const save = () => {
    const target = isNew ? ruleId : id
    setSaving(true)
    setFailure(null)
    sendJSON('PUT', api(`rule?rule=${encodeURIComponent(target)}`), { source, create: isNew, reason: reason.trim() || undefined }).then(
      () => { location.hash = href(['rules'], { q: target, saved: target }) },
      e => { setSaving(false); setFailure(e.data?.error ? `${label(problemLabels, e.data.error.kind, e.data.error.message)}${e.data.error.field ? ` (${fieldName(e.data.error.field)})` : ''}` : e.message) })
  }
  const remove = () => {
    setAsking(false)
    setSaving(true)
    sendJSON('DELETE', api(`rule?rule=${encodeURIComponent(id)}`), reason.trim() ? { reason: reason.trim() } : undefined).then(
      () => { location.hash = href(['rules'], { q: id }) },
      e => { setSaving(false); setFailure(e.data?.error ? label(problemLabels, e.data.error.kind) : e.message) })
  }
  const canSave = !saving && !pending && draft && !err && !localError && !!ruleId
  return html`
    <header class="editor-head">
      <div>
        <a class="back" href="#/rules">← Все правила</a>
        <h1>${isNew ? 'Новое правило' : html`Правило <code>${id}</code>`}</h1>
        <div class="card-sub">
          ${info?.builtin && html`<span class="badge info" title=${info.set ? info.set + '.yaml' : ''}>Встроенное</span>`}
          ${info?.file && info.file !== schema.rules_file && html`<span class="badge" title="Файл проекта, где правило задано или переопределено">${info.file}</span>`}
          ${(info?.layers || []).filter(l => l !== schema.rules_file && l !== info.file).map(l => html`<span class="badge" title="Тоже меняет это правило">${l}</span>`)}
          ${info?.console && html`<span class="badge accent" title=${'Хранится в ' + schema.rules_file}>${info.base_yaml ? 'Изменено в консоли' : 'Создано в консоли'}</span>`}
          ${!info && html`<span class="badge accent">Сохранится в ${schema.rules_file}</span>`}
          ${dirty && html`<span class="badge warn">Не сохранено</span>`}
        </div>
      </div>
      <span class="spacer"></span>
      <div class="segmented" role="group" aria-label="Вид редактора">
        <button type="button" aria-pressed=${mode === 'form'} disabled=${pending} onClick=${() => mode !== 'form' && toForm()}>Форма</button>
        <button type="button" aria-pressed=${mode === 'yaml'} disabled=${pending} onClick=${() => mode !== 'yaml' && toYAML()}>YAML</button>
      </div>
      ${info && html`<a class="btn" href=${href(['rule-history'], { rule: id })}>История</a>`}
      ${info?.console && html`<button type="button" class="btn" disabled=${saving || pending || dirty || validatedSource !== source}
        title=${dirty ? 'Сначала сохраните или отмените правки в редакторе' : ''} onClick=${() => setMoving(true)}>Перенести в файл…</button>`}
      ${info?.console && html`<button type="button" class="btn" disabled=${saving} onClick=${() => setAsking(true)}>${info.base_yaml ? 'Сбросить изменения консоли' : 'Удалить'}</button>`}
      <a class="btn" href="#/rules">Отмена</a>
      <button type="button" class="btn primary" disabled=${!canSave} onClick=${save} title=${err ? 'Сначала исправьте ошибку' : ''}>${saving ? 'Сохраняю…' : 'Сохранить и применить'}</button>
    </header>
    <${ProblemBanner} error=${err} local=${localError || failure}/>
    ${moving && html`<${PromoteDialog} ids=${[id]} writable=${status.rule_promote} onClose=${() => setMoving(false)}
      onMoved=${target => { setMoving(false); onMoved(target) }}/>`}
    ${asking && html`<div class="confirm-bar audit-dialog" role="alertdialog" aria-labelledby="reset-title">
      <div><strong id="reset-title">${info.base_yaml ? html`Сбросить изменения консоли в <code>${id}</code>?` : html`Удалить правило <code>${id}</code>?`}</strong>
        <span class="block muted small">${info.base_yaml ? `Правило вернётся к версии из ${info.layers?.filter(l => l !== schema.rules_file).pop() || 'встроенного набора'}.` : 'Найденные им значения перестанут маскироваться.'}</span></div>
      <${ReasonField} value=${reason} onChange=${setReason}/>
      <div class="row-actions"><button type="button" class="btn danger" onClick=${remove}>${info.base_yaml ? 'Сбросить' : 'Удалить'}</button>
        <button type="button" class="btn" onClick=${() => setAsking(false)}>Отмена</button></div></div>`}
    <div class="editor-grid">
      <div class="editor-main">
        <${ReasonField} value=${reason} onChange=${setReason} label="Комментарий к изменению"/>
        ${mode === 'form' ? html`<${RuleForm} model=${model} set=${set} schema=${schema} captures=${draft?.captures || []} err=${err} isNew=${isNew}/>`
          : html`<div class="yaml-pane">
              <textarea class="mono yaml" spellcheck="false" value=${yamlText} onInput=${e => setYamlText(e.target.value)} aria-label="YAML правила"></textarea>
              <p class="muted small">Одно правило целиком, без ключей <code>version</code> и <code>override</code>. В <code>${schema.rules_file}</code> консоль запишет только поля, которые отличаются от версии ниже. Комментарии не сохраняются.</p>
              ${info?.patch && html`<details><summary class="muted small">Что хранится в ${schema.rules_file}</summary><pre class="code">${info.patch}</pre></details>`}
              ${info?.base_yaml && info?.console && html`<details><summary class="muted small">Версия без изменений консоли</summary><pre class="code">${info.base_yaml}</pre></details>`}
            </div>`}
      </div>
      <aside class="editor-side">
        <${Sandbox} ruleId=${ruleId} sample=${sample} setSample=${setSample} draft=${draft} pending=${pending}/>
        <${Backtest} source=${source} replaces=${replaces} disabled=${!draft || !!err} originals=${!!status?.store_originals}/>
      </aside>
    </div>`
}

export function RuleEditor({ id, query, status }) {
  const isNew = !id
  const from = query.get('from')
  const [movedTo, setMovedTo] = useState('')
  const schema = useFetch(api('rule-schema'))
  const src = useFetch(id ? api(`rule-source?rule=${encodeURIComponent(id)}`) : from ? api(`rule-source?rule=${encodeURIComponent(from)}`) : null, movedTo)
  const [template, setTemplate] = useState(templates[0].id)
  if (status && !status.rule_control) {
    return html`<section class="page"><a class="back" href="#/rules">← Все правила</a>
      <${Notice} tone="warn">Редактор доступен только в режиме <code>rules: {console: write}</code>. Задайте его в конфиге и перезапустите сервер.<//></section>`
  }
  const failed = schema.error || src.error
  if (failed) return html`<section class="page"><a class="back" href="#/rules">← Все правила</a><${Notice} tone="danger">${failed}<//></section>`
  if (!schema.data || (id || from) && !src.data) return html`<section class="page"><${Loading}/></section>`
  const info = id ? src.data : null
  let initial, sample
  if (info) {
    initial = info.model
    sample = stored('llm-guard:rule-sample:' + id, '')
  } else if (from) {
    // A copy starts as a new project rule with the same detection.
    initial = { ...src.data.model, id: `${from}_copy` }
    sample = stored('llm-guard:rule-sample:' + from, '')
  } else {
    const t = templates.find(x => x.id === template)
    initial = t.rule
    sample = t.sample
  }
  return html`<section class="page editor-page">
    ${isNew && !from && html`<div class="template-bar"><span class="muted">Начать с шаблона:</span>
      <div class="segmented">${templates.map(t => html`<button type="button" aria-pressed=${t.id === template} onClick=${() => setTemplate(t.id)}>${t.label}</button>`)}</div></div>`}
    ${movedTo && html`<${Notice} tone="ok">Правило перенесено в <code>${movedTo}</code>.<//>`}
    <${EditorBody} onMoved=${setMovedTo} key=${id || from || template} schema=${schema.data} info=${info} initial=${initial} initialSample=${sample} isNew=${isNew} status=${status}/>
  </section>`
}
