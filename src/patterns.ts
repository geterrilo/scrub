/**
 * Elementary rules: sensitive key names, email addresses, IP addresses, card numbers, query strings
 * and URLs. Pure logic with a linear cost (no catastrophic backtracking, no I/O). The walk through
 * an event is in `scrub.ts`.
 */

import { FILTERED } from './markers.ts'
import { filterRanges, hideRanges, type Range } from './ranges.ts'
import { knownSecrets, swallowedSecrets } from './secrets.ts'

// --- Key names ------------------------------------------------------------------------------

/** Whole words that make a key sensitive (the other cases go through `SENSITIVE_PARTS`). */
const SENSITIVE_WORDS = new Set([
  'auth',
  'pass',
  'pw',
  'pwd',
  'passcode',
  'pin',
  'otp',
  'sid',
  'jwt',
  'bearer',
  'cvv',
  'cvc',
  'mail',
  'email',
])

/**
 * Parts of the joined name (lower case, no separator) that make a key sensitive: they also catch
 * `accesstoken`, `clientsecret` or `csrfmiddlewaretoken`. `author` and `authority` hold none of
 * these parts and are not filtered.
 */
const SENSITIVE_PARTS = [
  'token',
  'secret',
  'password',
  'passwd',
  'passphrase',
  'passcode',
  'passwort',
  'motdepasse',
  'apikey',
  'appkey', // APP_KEY of Laravel
  'authorization',
  'authtoken',
  'authkey',
  'authheader',
  'cookie',
  'session',
  'sessionid',
  'sessid',
  'csrf',
  'xsrf',
  'credential',
  'privatekey',
  'accesskey',
  'creditcard',
  'cardnumber',
  'email',
]

const keyCache = new Map<string, boolean>()
const KEY_CACHE_MAX = 5000
const KEY_CACHE_NAME_MAX = 100

/** Length beyond which only the start and the end of a name are evaluated. */
const MAX_KEY_EVALUATED = 256

/**
 * Words of a name, in lower case: non-alphanumeric separators (ASCII) and camelCase boundaries
 * (`sessionId`, `XSRFToken`). A single loop, linear.
 */
function splitWords(name: string): string[] {
  const words: string[] = []
  let start = -1
  const isUpper = (code: number) => code >= 65 && code <= 90
  const isLower = (code: number) => code >= 97 && code <= 122
  const isDigit = (code: number) => code >= 48 && code <= 57
  for (let index = 0; index < name.length; index++) {
    const code = name.charCodeAt(index)
    if (!isUpper(code) && !isLower(code) && !isDigit(code)) {
      if (start >= 0) words.push(name.slice(start, index).toLowerCase())
      start = -1
      continue
    }
    if (start >= 0 && isUpper(code)) {
      const previous = name.charCodeAt(index - 1)
      const afterLower = isLower(previous) || isDigit(previous)
      const endsAcronym = isUpper(previous) && isLower(name.charCodeAt(index + 1))
      if (afterLower || endsAcronym) {
        words.push(name.slice(start, index).toLowerCase())
        start = -1
      }
    }
    if (start < 0) start = index
  }
  if (start >= 0) words.push(name.slice(start).toLowerCase())
  return words
}

/**
 * Whether a key name suggests a secret or an email address. Case-insensitive; the name is split
 * into words (non-alphanumeric separators, camelCase boundaries). A name of more than
 * `2 * MAX_KEY_EVALUATED` characters is evaluated on its first and last characters: the cost stays
 * bounded, whatever the length.
 */
export function isSensitiveKey(name: string): boolean {
  const cached = keyCache.get(name)
  if (cached !== undefined) return cached
  const evaluated =
    name.length > 2 * MAX_KEY_EVALUATED
      ? `${name.slice(0, MAX_KEY_EVALUATED)}_${name.slice(-MAX_KEY_EVALUATED)}`
      : name
  const words = splitWords(evaluated)
  const joined = words.join('')
  const result =
    words.some((word) => SENSITIVE_WORDS.has(word)) ||
    SENSITIVE_PARTS.some((part) => joined.includes(part))
  if (keyCache.size < KEY_CACHE_MAX && name.length <= KEY_CACHE_NAME_MAX) {
    keyCache.set(name, result)
  }
  return result
}

// --- Free text ------------------------------------------------------------------------------

const EMAIL_LOCAL = /[A-Za-z0-9._%+-]/
const EMAIL_DOMAIN = /[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*/y

/** Email addresses: local part, `@`, domain (the dot is optional: `a@localhost`). Linear. */
function emails(text: string): Range[] {
  const ranges: Range[] = []
  if (!text.includes('@')) return ranges
  let copied = 0
  let at = text.indexOf('@')
  while (at !== -1) {
    let start = at
    while (start > copied && EMAIL_LOCAL.test(text.charAt(start - 1))) start--
    EMAIL_DOMAIN.lastIndex = at + 1
    const domain = EMAIL_DOMAIN.exec(text)
    if (start < at && domain) {
      copied = at + 1 + domain[0].length
      ranges.push([start, copied])
      at = text.indexOf('@', copied)
    } else {
      at = text.indexOf('@', at + 1)
    }
  }
  return ranges
}

function passesLuhn(digits: string): boolean {
  let sum = 0
  let doubled = false
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits.charCodeAt(i) - 48
    if (doubled) {
      digit *= 2
      if (digit > 9) digit -= 9
    }
    sum += digit
    doubled = !doubled
  }
  return sum % 10 === 0
}

/** JSON integer of 13 to 19 digits that passes Luhn (a card number sent as a number). */
export function isCardNumber(value: number): boolean {
  if (!Number.isInteger(value)) return false
  const digits = String(Math.abs(value))
  return /^[0-9]{13,19}$/.test(digits) && passesLuhn(digits)
}

const isDigitCode = (code: number) => code >= 48 && code <= 57

/** Luhn on `digits[from, to)`, without a copy. */
function passesLuhnRange(digits: number[], from: number, to: number): boolean {
  let sum = 0
  let doubled = false
  for (let index = to - 1; index >= from; index--) {
    let digit = digits[index] as number
    if (doubled) {
      digit *= 2
      if (digit > 9) digit -= 9
    }
    sum += digit
    doubled = !doubled
  }
  return sum % 10 === 0
}

// Buffers reused from one call to the next: no allocation per run of digits.
const chainDigits: number[] = []
const groupStarts: number[] = []
const groupEnds: number[] = []
const groupOffsets: number[] = []

/**
 * Well-formed UUID (version 1 to 8, RFC 9562 variant), with no letter, digit or hyphen glued to it:
 * a longer run of groups is not a UUID. Every part has a fixed length: linear.
 */
const UUID =
  /(?<![A-Za-z0-9-])[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![A-Za-z0-9-])/gi

function uuids(text: string): Range[] {
  const ranges: Range[] = []
  UUID.lastIndex = 0
  for (let match = UUID.exec(text); match; match = UUID.exec(text)) {
    ranges.push([match.index, UUID.lastIndex])
  }
  return ranges
}

/**
 * Card numbers: groups of digits separated by a single space or hyphen; any run of consecutive
 * groups that totals 13 to 19 digits and passes Luhn is filtered. The digits of a run are read
 * once; each candidate window costs at most 19 operations. UUIDs are hidden from this rule only:
 * their digits can pass Luhn, and must not extend a card number next to them.
 */
function cards(original: string): Range[] {
  const text = hideRanges(original, uuids(original))
  const ranges: Range[] = []
  let index = 0
  const length = text.length
  while (index < length) {
    if (!isDigitCode(text.charCodeAt(index))) {
      index++
      continue
    }
    chainDigits.length = 0
    groupStarts.length = 0
    groupEnds.length = 0
    groupOffsets.length = 0
    let position = index
    for (;;) {
      groupStarts.push(position)
      groupOffsets.push(chainDigits.length)
      let end = position
      while (end < length && isDigitCode(text.charCodeAt(end))) {
        chainDigits.push(text.charCodeAt(end) - 48)
        end++
      }
      groupEnds.push(end)
      const separator = text.charAt(end)
      if (
        (separator === ' ' || separator === '-') &&
        end + 1 < length &&
        isDigitCode(text.charCodeAt(end + 1))
      ) {
        position = end + 1
      } else {
        position = end
        break
      }
    }
    index = position
    groupOffsets.push(chainDigits.length)
    if (chainDigits.length < 13) continue
    for (let first = 0; first < groupStarts.length; first++) {
      const fromDigit = groupOffsets[first] as number
      let last = -1
      for (let candidate = first; candidate < groupStarts.length; candidate++) {
        const toDigit = groupOffsets[candidate + 1] as number
        const digitCount = toDigit - fromDigit
        if (digitCount > 19) break
        if (digitCount >= 13 && passesLuhnRange(chainDigits, fromDigit, toDigit)) last = candidate
      }
      if (last !== -1) {
        ranges.push([groupStarts[first] as number, groupEnds[last] as number])
        first = last
      }
    }
  }
  return ranges
}

const IPV4 = /(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)/g

function ipv4s(text: string): Range[] {
  const ranges: Range[] = []
  IPV4.lastIndex = 0
  for (let match = IPV4.exec(text); match; match = IPV4.exec(text)) {
    const octets = match[0].split('.').map(Number)
    if (octets.some((octet) => octet > 255)) continue
    // N.0.0.0 is a /8 network, never a host: reduced version number of Chromium browsers.
    if (octets[1] === 0 && octets[2] === 0 && octets[3] === 0) continue
    ranges.push([match.index, IPV4.lastIndex])
  }
  return ranges
}

/** Runs of hexadecimal digits and `:`: IPv6 candidates, validated by `isIpv6`. */
const IPV6_RUN = /[0-9A-Fa-f:]{2,}/g
const WORD_CHAR = /\w/

/** IPv6: 8 groups of 1 to 4 digits, or the compressed form with a single `::` (7 groups at most). */
function isIpv6(candidate: string): boolean {
  const validGroups = (groups: string[]) =>
    groups.every((group) => group.length >= 1 && group.length <= 4)
  const compressed = candidate.indexOf('::')
  if (compressed === -1) {
    const groups = candidate.split(':')
    return groups.length === 8 && validGroups(groups)
  }
  if (candidate.indexOf('::', compressed + 1) !== -1) return false
  let count = 0
  for (const side of [candidate.slice(0, compressed), candidate.slice(compressed + 2)]) {
    if (side === '') continue
    const groups = side.split(':')
    if (!validGroups(groups)) return false
    count += groups.length
  }
  return count >= 1 && count <= 7
}

/**
 * IPv6: a maximal run of `[0-9a-f:]` is a candidate. A single leading or trailing `:` is a text
 * separator (`ip:2001:db8::1`, `from:fe80::1:`); without it, the run must not touch a word
 * (`std::string` is not an address).
 */
function ipv6s(text: string): Range[] {
  const ranges: Range[] = []
  if (!text.includes(':')) return ranges
  IPV6_RUN.lastIndex = 0
  for (let run = IPV6_RUN.exec(text); run; run = IPV6_RUN.exec(text)) {
    const [match] = run
    const offset = run.index
    let start = 0
    let end = match.length
    if (match.charAt(0) === ':' && match.charAt(1) !== ':') start = 1
    if (match.charAt(end - 1) === ':' && match.charAt(end - 2) !== ':') end--
    if (start === 0 && WORD_CHAR.test(text.charAt(offset - 1))) continue
    if (end === match.length && WORD_CHAR.test(text.charAt(offset + match.length))) continue
    if (isIpv6(match.slice(start, end))) ranges.push([offset + start, offset + end])
  }
  return ranges
}

/**
 * Laravel application key (`php artisan key:generate`): `base64:` followed by 32 bytes in base64
 * (43 characters and one `=`), or 16 bytes for AES-128 (22 characters and `==`). The `/` can be
 * escaped as `\/` (`json_encode`). Not next to another base64 character. The two classes of the
 * group do not overlap: no backtracking.
 */
const LARAVEL_APP_KEY =
  /(?<![A-Za-z0-9+/])base64:(?:(?:[A-Za-z0-9+]|\\?\/){43}=|(?:[A-Za-z0-9+]|\\?\/){22}==)(?![A-Za-z0-9+/=])/g

function laravelKeys(text: string): Range[] {
  const ranges: Range[] = []
  if (!text.includes('base64:')) return ranges
  LARAVEL_APP_KEY.lastIndex = 0
  for (let key = LARAVEL_APP_KEY.exec(text); key; key = LARAVEL_APP_KEY.exec(text)) {
    ranges.push([key.index, LARAVEL_APP_KEY.lastIndex])
  }
  return ranges
}

/** Applied in this order, each on a text where the matches of the previous ones are hidden. */
const RULES = [laravelKeys, emails, cards, ipv4s, ipv6s]

/**
 * Replaces Laravel application keys, email addresses, card numbers (Luhn), IPv4 and IPv6 addresses,
 * and secrets with a known format; the rest of the text is kept. Secrets are searched in the original
 * text, then where the other matches are hidden (a token glued to one of them has no boundary
 * before), and all are filtered together: no rule can hide a match of another one.
 */
export function scrubText(text: string): string {
  const secrets = knownSecrets(text)
  const matches: Range[] = []
  let visible = text
  for (const rule of RULES) {
    const found = rule(visible)
    if (found.length === 0) continue
    visible = hideRanges(visible, found)
    for (const range of found) matches.push(range)
  }
  if (matches.length === 0) return filterRanges(text, secrets)
  return filterRanges(text, [
    ...matches,
    ...secrets,
    ...knownSecrets(visible),
    ...swallowedSecrets(text, matches),
  ])
}

// --- Query strings and URLs -----------------------------------------------------------------

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, ' '))
  } catch {
    return value
  }
}

/**
 * Encoded parameter value (`%40`, `+`): if the decoded value holds an email address, an IP address
 * or a card number, it is filtered as a whole.
 */
export function scrubEncodedValue(value: string): string {
  if (!/[%+]/.test(value)) return value
  const decoded = safeDecode(value)
  // Pattern, or sensitive name/value pairs (JSON, form encoded in the value).
  const clean = scrubText(decoded) === decoded && scrubKeyValues(decoded) === decoded
  return clean ? value : FILTERED
}

/**
 * Query string `a=1&b=2` (separators `&` and `;`, leading `?` accepted): the value of a parameter
 * with a sensitive name, or whose decoded value holds an email address, an IP address or a card
 * number, becomes `[Filtered]`; the rest is kept as is (never encoded again).
 */
export function scrubQueryString(query: string): string {
  return query
    .split(/([&;])/)
    .map((part, index) => {
      if (index % 2 === 1) return part
      const equals = part.indexOf('=')
      if (equals === -1) return part
      const name = part.slice(part.startsWith('?') ? 1 : 0, equals)
      const value = part.slice(equals + 1)
      const kept = isSensitiveKey(safeDecode(name)) ? FILTERED : scrubEncodedValue(value)
      return `${part.slice(0, equals + 1)}${kept}`
    })
    .join('')
}

const SCHEME = /^[a-z][a-z0-9+.-]*$/i

/**
 * Credentials of a URL of any scheme (`postgres://app:Pa$$w0rd!@db/x`): from the end of `://` to the
 * last `@` before the first `/`, `?` or blank. A `#` or a `@` in the password does not stop it.
 */
function scrubUserinfo(url: string): string {
  const schemeEnd = url.indexOf('://')
  if (schemeEnd <= 0 || !SCHEME.test(url.slice(0, schemeEnd))) return url
  const authority = schemeEnd + 3
  let end = authority
  while (end < url.length && !/[/?\s]/.test(url.charAt(end))) end++
  const at = url.lastIndexOf('@', end - 1)
  return at < authority ? url : `${url.slice(0, authority)}${FILTERED}${url.slice(at)}`
}

/** URL: credentials replaced, sensitive parameters of the query and fragment filtered. */
function scrubUrl(url: string): string {
  const withoutUserinfo = scrubUserinfo(url)
  const hash = withoutUserinfo.indexOf('#')
  const beforeHash = hash === -1 ? withoutUserinfo : withoutUserinfo.slice(0, hash)
  const question = beforeHash.indexOf('?')
  let out = question === -1 ? beforeHash : beforeHash.slice(0, question)
  if (question !== -1) out += `?${scrubQueryString(beforeHash.slice(question + 1))}`
  if (hash !== -1) {
    const fragment = withoutUserinfo.slice(hash + 1)
    out += `#${fragment.includes('=') ? scrubQueryString(fragment) : fragment}`
  }
  return out
}

const SCHEME_CHAR = /[A-Za-z0-9+.-]/
const URL_STOP = /[\s"'<>]/
const MAX_SCHEME_LENGTH = 16

/**
 * Scrubs each `scheme://...` URL of the text (up to the next blank, quote or angle bracket):
 * credentials, sensitive parameters of the query and fragment. A single pass.
 */
function scrubEmbeddedUrls(text: string): string {
  let out = ''
  let copied = 0
  for (let at = text.indexOf('://'); at !== -1; ) {
    let start = at
    while (
      start > copied &&
      at - start < MAX_SCHEME_LENGTH &&
      SCHEME_CHAR.test(text.charAt(start - 1))
    ) {
      start--
    }
    while (start < at && !/[A-Za-z]/.test(text.charAt(start))) start++
    let end = at + 3
    while (end < text.length && !URL_STOP.test(text.charAt(end))) end++
    if (start < at) {
      out += text.slice(copied, start) + scrubUrl(text.slice(start, end))
      copied = end
    }
    at = text.indexOf('://', end)
  }
  return out + text.slice(copied)
}

const NAME_CHAR = /[A-Za-z0-9_.[\]-]/
const VALUE_STOP = /[\s&;,}\]"'<>]/
const MAX_NAME_LENGTH = 100

const isBlank = (char: string) => char === ' ' || char === '\t'
const isQuote = (char: string) => char === '"' || char === "'"

/** Start of the name (at most `MAX_NAME_LENGTH` characters) that ends at `end`, not before `floor`. */
function nameStart(text: string, end: number, floor: number): number {
  let start = end
  while (start > floor && end - start < MAX_NAME_LENGTH && NAME_CHAR.test(text.charAt(start - 1))) {
    start--
  }
  return start
}

/**
 * Length of the name/value separator at `index`: `:`, `=`, `=>` or their URL-encoded form `%3A`,
 * `%3D` (case-insensitive). 0 if there is none.
 */
function separatorLength(text: string, index: number): number {
  const char = text.charAt(index)
  if (char === ':') return 1
  if (char === '=') return text.charAt(index + 1) === '>' ? 2 : 1
  if (char === '%' && text.charAt(index + 1) === '3' && index + 2 < text.length) {
    return 'dDaA'.includes(text.charAt(index + 2)) ? 3 : 0
  }
  return 0
}

/**
 * Name before the separator at `separator`: bare (`password`) or between quotes, which can be
 * escaped (`"password"`, `\"password\"`), with optional blanks before the separator.
 */
function nameBefore(text: string, separator: number, floor: number): string | null {
  let end = separator
  while (end > floor && isBlank(text.charAt(end - 1))) end--
  if (end <= floor) return null
  const last = text.charAt(end - 1)
  const quoted = isQuote(last)
  let nameEnd = quoted ? end - 1 : end
  if (quoted && nameEnd > floor && text.charAt(nameEnd - 1) === '\\') nameEnd--
  const start = nameStart(text, nameEnd, floor)
  if (start === nameEnd) return null
  if (quoted && (start <= floor || text.charAt(start - 1) !== last)) return null
  return text.slice(start, nameEnd)
}

const BLOCK_CLOSERS: Record<string, string> = { '[': ']', '{': '}', '(': ')' }

/** Names whose value runs to the end of the line (`Authorization: Bearer abc def`). */
const isLineValueName = (name: string) =>
  /authorization|cookie/i.test(name.replace(/[^A-Za-z]/g, ''))

/**
 * Range `[from, to)` to replace for the value that starts at `start`: the inside of a quoted string
 * (escaped quotes or not, up to the end of the text if it is not closed), the whole line for a
 * header, a `[...]`, `{...}` or `(...)` block up to its balanced delimiter (or the end of the text),
 * else the token up to the next separator.
 */
function valueRange(text: string, start: number, lineValue: boolean): [number, number] | null {
  const length = text.length
  const first = text.charAt(start)
  if (first === '') return null

  const escaped = first === '\\' && isQuote(text.charAt(start + 1))
  if (escaped || isQuote(first)) {
    const quote = escaped ? text.charAt(start + 1) : first
    const from = start + (escaped ? 2 : 1)
    let end = from
    while (end < length) {
      const char = text.charAt(end)
      if (escaped ? char === '\\' && text.charAt(end + 1) === quote : char === quote) break
      end += !escaped && char === '\\' ? 2 : 1
    }
    return from < Math.min(end, length) ? [from, Math.min(end, length)] : null
  }

  if (lineValue) {
    let end = start
    while (end < length && text.charAt(end) !== '\n' && text.charAt(end) !== '\r') end++
    return end > start ? [start, end] : null
  }

  const closer = BLOCK_CLOSERS[first]
  if (closer !== undefined) {
    let depth = 0
    let end = start
    while (end < length) {
      const char = text.charAt(end)
      if (char === first) depth++
      else if (char === closer && --depth === 0) {
        end++
        break
      }
      end++
    }
    return [start, end]
  }

  let end = start
  while (end < length && !VALUE_STOP.test(text.charAt(end))) end++
  return end > start ? [start, end] : null
}

const TAG_NAME_CHAR = /[A-Za-z0-9_.:-]/
const MAX_TAG_LENGTH = 2000
const LABEL_ATTRIBUTES = new Set(['name', 'key', 'id'])

/**
 * Opening tag `<...>` from `open` to `close` (the next `>`, with no `<` in between):
 * - attribute with a sensitive name (`<input password="x">`): its value;
 * - `name`, `key` or `id` that holds a sensitive name, with a `value` attribute (`<input
 *   name="password" value="x">`): the value of `value`;
 * - tag with a sensitive name (`<password>x</password>`): the text up to the next `<`.
 * Returns the ranges to filter (sorted) and the position to resume from.
 */
function tagRanges(
  text: string,
  open: number,
  close: number,
  nextOpen: number,
): { ranges: Range[]; end: number } | null {
  if (!/[A-Za-z]/.test(text.charAt(open + 1))) return null
  let nameEnd = open + 1
  while (nameEnd < close && TAG_NAME_CHAR.test(text.charAt(nameEnd))) nameEnd++
  const ranges: Range[] = []
  let labelled = false
  let labelledValue: Range | null = null
  for (let equals = nameEnd; equals < close; equals++) {
    if (text.charAt(equals) !== '=') continue
    const attribute = text.slice(nameStart(text, equals, nameEnd), equals)
    let from = equals + 1
    while (isBlank(text.charAt(from))) from++
    const quote = text.charAt(from)
    if (attribute === '' || !isQuote(quote)) continue
    let to = from + 1
    while (to < close && text.charAt(to) !== quote) to++
    if (to >= close) continue
    const range: Range = [from + 1, to]
    const lower = attribute.toLowerCase()
    if (lower === 'value') labelledValue = range
    else if (isSensitiveKey(attribute) && to > from + 1) ranges.push(range)
    if (LABEL_ATTRIBUTES.has(lower) && isSensitiveKey(text.slice(from + 1, to))) labelled = true
    equals = to
  }
  if (labelled && labelledValue !== null && labelledValue[1] > labelledValue[0])
    ranges.push(labelledValue)
  ranges.sort((a, b) => a[0] - b[0])
  let end = close
  if (isSensitiveKey(text.slice(open + 1, nameEnd)) && text.charAt(close - 1) !== '/') {
    const textEnd = nextOpen === -1 ? text.length : nextOpen
    if (textEnd > close + 1 && text.slice(close + 1, textEnd).trim() !== '') {
      ranges.push([close + 1, textEnd])
      end = textEnd
    }
  }
  return { ranges, end }
}

/**
 * Name/value pairs in free text (JSON truncated or encoded twice, form body, query without a URL,
 * headers, code literals...): `name=value`, `name: value`, `name => value`, `"name": "value"`,
 * `\"name\":\"value\"`, `name%3Dvalue`, with optional blanks around the separator. When the name is
 * sensitive, the value becomes `[Filtered]`: the next token, the quoted string (up to the end of
 * the text if it is not closed), the whole `[...]` or `{...}` block, or the whole line for
 * `authorization` and `cookie`. The name is a whole word (`bypass: true` is not `pass`). A single
 * pass, no regular expression that backtracks.
 */
export function scrubKeyValues(text: string): string {
  let out = ''
  let copied = 0
  // Next `>` and `<` (cached: the index never goes back), -2 until they are searched.
  let nextClose = -2
  let nextOpen = -2
  for (let index = 0; index < text.length; index++) {
    if (text.charAt(index) === '<') {
      if (nextClose !== -1 && nextClose < index) nextClose = text.indexOf('>', index + 1)
      if (nextOpen !== -1 && nextOpen <= index) nextOpen = text.indexOf('<', index + 1)
      const isTag =
        nextClose !== -1 &&
        nextClose - index <= MAX_TAG_LENGTH &&
        (nextOpen === -1 || nextOpen > nextClose)
      const tag = isTag ? tagRanges(text, index, nextClose, nextOpen) : null
      if (tag !== null && tag.ranges.length > 0) {
        for (const [from, to] of tag.ranges) {
          out += text.slice(copied, from) + FILTERED
          copied = to
        }
        index = tag.end - 1
      }
      continue
    }
    const separator = separatorLength(text, index)
    if (separator === 0) continue
    const name = nameBefore(text, index, copied)
    if (name === null || !isSensitiveKey(name)) continue
    let valueStart = index + separator
    while (isBlank(text.charAt(valueStart))) valueStart++
    const range = valueRange(text, valueStart, isLineValueName(name))
    if (range === null) continue
    out += text.slice(copied, range[0]) + FILTERED
    copied = range[1]
    index = range[1] - 1
  }
  return out + text.slice(copied)
}

/**
 * Path or file name exempt from the pattern scan (symbolication): only the sensitive parameters of
 * a query and the credentials of a URL are scrubbed.
 */
export function scrubUrlsOnly(text: string): string {
  return scrubKeyValues(scrubEmbeddedUrls(text))
}

/**
 * Free text: URLs anywhere in it (credentials, query, fragment), sensitive name/value pairs, then
 * email addresses, IP addresses and card numbers. The rest of the text is kept.
 */
export function scrubString(text: string): string {
  return scrubText(scrubKeyValues(scrubEmbeddedUrls(text)))
}
