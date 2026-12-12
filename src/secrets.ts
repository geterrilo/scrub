/**
 * Secrets recognized by their format alone, without a telling name next to them: tokens with a
 * fixed prefix, JWTs, `Bearer` tokens, PEM private keys and IBANs. Only formats that cannot be
 * mistaken: a text that merely looks like one is kept. Linear cost.
 */
import type { Range } from './ranges.ts'

/**
 * End of an escaped or URL-encoded character (`\n`, `\u0022`, `%20`): its last letter or digit is not
 * part of the word that follows.
 */
const AFTER_ESCAPE = String.raw`(?<=\\[bfnrt]|\\u[0-9A-Fa-f]{4}|%[0-9A-Fa-f]{2})`

/**
 * Tokens with a fixed prefix. Publishable keys (Stripe `pk_`) are public by design: kept. A match
 * starts at the beginning of a run only, so a long run is read once.
 */
const PREFIXED_TOKEN_FORMATS = [
  '[sr]k_(?:live|test)_[A-Za-z0-9]{16,}', // Stripe
  'whsec_[A-Za-z0-9+/]{24,}=*', // Stripe and Svix webhooks
  'gh[pousr]_[A-Za-z0-9]{36,}', // GitHub
  'github_pat_[A-Za-z0-9_]{50,}',
  'glpat-[A-Za-z0-9_-]{20,}', // GitLab
  '(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])', // AWS
  'AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])', // Google
  'xox[a-z]-[A-Za-z0-9-]{10,}', // Slack
  'xapp-[0-9]-[A-Za-z0-9-]{10,}',
  'npm_[A-Za-z0-9]{36,}',
  'sk-(?:proj|svcacct|admin|ant)-[A-Za-z0-9_-]{20,}', // OpenAI, Anthropic
  'sk-[A-Za-z0-9]{40,}(?![A-Za-z0-9_-])',
  'SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])', // SendGrid
  'errilo_[A-Za-z0-9]{2,48}\\.[A-Za-z0-9_-]{40,}', // Errilo
  'sntry[su]_[A-Za-z0-9+/=_-]{20,}', // Sentry
  'eyJ[A-Za-z0-9_-]{5,}\\.eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]*', // JWT
].join('|')
const PREFIXED_TOKEN = new RegExp(
  `(?:(?<![A-Za-z0-9_-])|${AFTER_ESCAPE})(?:${PREFIXED_TOKEN_FORMATS})`,
  'g',
)
/** At a given position, whatever comes before. */
const PREFIXED_TOKEN_HERE = new RegExp(PREFIXED_TOKEN_FORMATS, 'y')

/** `Bearer`, then blanks and quotes before the token, escaped or URL-encoded too. */
const BEARER_WORD = String.raw`bearer(?:[ \t"'+]|\\[nrt"']|%2[027]|%0[9ad]){1,8}`
const bearer = (words: string) =>
  new RegExp(
    `(?:(?<![A-Za-z0-9])|${AFTER_ESCAPE})(${words})${String.raw`([a-z0-9._~+/-]+=*)`}`,
    'gi',
  )
const BEARER = bearer(BEARER_WORD)
/**
 * Searched besides `BEARER`, which takes the second word for a token. The token can be the last
 * `bearer` of a long run, so the run always matches: it is read once.
 */
const REPEATED_BEARER = bearer(`(?:${BEARER_WORD}){2,}`)
const MIN_BEARER_LENGTH = 16

function prefixedTokens(text: string, ranges: Range[]): void {
  PREFIXED_TOKEN.lastIndex = 0
  for (let match = PREFIXED_TOKEN.exec(text); match; match = PREFIXED_TOKEN.exec(text)) {
    ranges.push([match.index, PREFIXED_TOKEN.lastIndex])
  }
}

/** `Bearer <token>`: the word is kept. Ordinary words (`Bearer authentication`) have no digit. */
function bearerTokens(text: string, pattern: RegExp, ranges: Range[]): void {
  pattern.lastIndex = 0
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    const [, word = '', token = ''] = match
    if (token.length < MIN_BEARER_LENGTH || !/[0-9]/.test(token)) continue
    ranges.push([match.index + word.length, pattern.lastIndex])
  }
}

const pemMarkers = (space: string) =>
  ['BEGIN', 'END'].map(
    (word) =>
      new RegExp(
        `-----${word}${space}(?:[A-Z0-9]{1,16}${space}){0,3}PRIVATE${space}KEY(?:${space}BLOCK)?-----`,
        'g',
      ),
  ) as [begin: RegExp, end: RegExp]
/**
 * Searched apart: a key that begins in clear is not closed by an encoded marker, it is filtered up
 * to the end of the text.
 */
const PRIVATE_KEYS = [pemMarkers(' '), pemMarkers(String.raw`(?: |%20|\+)`)] as const

/** PEM private keys, markers included; a truncated key is filtered up to the end of the text. */
function privateKeys(text: string, [begin, end]: [RegExp, RegExp], ranges: Range[]): void {
  begin.lastIndex = 0
  for (let match = begin.exec(text); match; match = begin.exec(text)) {
    end.lastIndex = begin.lastIndex
    const closed = end.test(text)
    const to = closed ? end.lastIndex : text.length
    ranges.push([match.index, to])
    if (!closed) return
    begin.lastIndex = to
  }
}

/** Length of an IBAN by country (IBAN registry, SWIFT). */
const IBAN_LENGTHS = new Map(
  Object.entries({
    15: 'NO',
    16: 'BE',
    18: 'DK FI FK FO GL NL SD',
    19: 'MK SI',
    20: 'AT BA EE KZ LT LU MN XK',
    21: 'CH HR LI LV',
    22: 'BG BH CR DE GB GE IE ME RS VA',
    23: 'AE GI IL IQ OM SO TL',
    24: 'AD CZ ES MD PK RO SA SE SK TN VG',
    25: 'LY PT ST',
    26: 'IS TR',
    27: 'BI DJ FR GR IT MC MR SM',
    28: 'AL AZ BY CY DO GT HN HU LB NI PL SV',
    29: 'BR EG PS QA UA',
    30: 'JO KW MU YE',
    31: 'MT SC',
    32: 'LC',
    33: 'RU',
  }).flatMap(([length, countries]) =>
    countries.split(' ').map((country): [string, number] => [country, Number(length)]),
  ),
)

const IBAN_START = new RegExp(`(?:(?<![A-Za-z0-9])|${AFTER_ESCAPE})[A-Z]{2}[0-9]{2}`, 'g')
const IBAN_CHAR = /[A-Z0-9]/
const WORD_CHAR = /[A-Za-z0-9]/

/** Check key of an IBAN: the first 4 characters moved to the end, letters as 10 to 35, mod 97. */
function hasValidKey(iban: string): boolean {
  let remainder = 0
  for (const char of iban.slice(4) + iban.slice(0, 4)) {
    const value = Number.parseInt(char, 36)
    remainder = (remainder * (value > 9 ? 100 : 10) + value) % 97
  }
  return remainder === 1
}

/** Length of the separator of two groups at `index`, 0 without one. */
function separatorLength(text: string, index: number): number {
  if (/[ +-]/.test(text.charAt(index))) return 1
  return text.startsWith('%20', index) ? 3 : 0
}

/** IBANs in capital letters, in one piece or in groups separated by a hyphen or a space (`%20`, `+`). */
function ibans(text: string, ranges: Range[]): void {
  IBAN_START.lastIndex = 0
  for (let start = IBAN_START.exec(text); start; start = IBAN_START.exec(text)) {
    const { index } = start
    const length = IBAN_LENGTHS.get(start[0].slice(0, 2))
    if (length === undefined) continue
    let iban = ''
    let end = index
    while (iban.length < length) {
      if (iban.length >= 4) end += separatorLength(text, end)
      const char = text.charAt(end)
      if (!IBAN_CHAR.test(char)) break
      iban += char
      end++
    }
    if (iban.length < length || WORD_CHAR.test(text.charAt(end)) || !hasValidKey(iban)) continue
    ranges.push([index, end])
  }
}

/** Where the secrets with a known format are in a text, in no order; ranges can overlap. */
export function knownSecrets(text: string): Range[] {
  const ranges: Range[] = []
  prefixedTokens(text, ranges)
  bearerTokens(text, BEARER, ranges)
  bearerTokens(text, REPEATED_BEARER, ranges)
  if (text.includes('-----BEGIN')) {
    for (const markers of PRIVATE_KEYS) privateKeys(text, markers, ranges)
  }
  ibans(text, ranges)
  return ranges
}

/** How far back a swallowed token can begin: enough for the keys and most JWTs, and a bounded cost. */
const MAX_SWALLOWED = 256

/**
 * Tokens that begin inside another match: the domain of `jane@example.comghp_...` reads `ghp` too, and
 * stops at the `_` that no domain holds.
 */
export function swallowedSecrets(text: string, matches: readonly Range[]): Range[] {
  const ranges: Range[] = []
  for (const [from, to] of matches) {
    if (text.charAt(to) !== '_') continue
    for (let start = Math.max(from, to - MAX_SWALLOWED); start < to; start++) {
      PREFIXED_TOKEN_HERE.lastIndex = start
      if (!PREFIXED_TOKEN_HERE.test(text)) continue
      ranges.push([start, PREFIXED_TOKEN_HERE.lastIndex])
      break
    }
  }
  return ranges
}
