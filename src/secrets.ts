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
const PREFIXED_TOKEN = new RegExp(
  `(?:(?<![A-Za-z0-9_-])|${AFTER_ESCAPE})(?:${[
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
  ].join('|')})`,
  'g',
)

/** Blanks and quotes between `Bearer` and the token, escaped or URL-encoded too. */
const BEARER = new RegExp(
  `(?:(?<![A-Za-z0-9])|${AFTER_ESCAPE})${String.raw`(bearer(?:[ \t"'+]|\\[nrt"']|%2[027]|%0[9ad]){1,8})([a-z0-9._~+/-]+=*)`}`,
  'gi',
)
const MIN_BEARER_LENGTH = 16

function prefixedTokens(text: string, ranges: Range[]): void {
  PREFIXED_TOKEN.lastIndex = 0
  for (let match = PREFIXED_TOKEN.exec(text); match; match = PREFIXED_TOKEN.exec(text)) {
    ranges.push([match.index, PREFIXED_TOKEN.lastIndex])
  }
}

/** `Bearer <token>`: the word is kept. Ordinary words (`Bearer authentication`) have no digit. */
function bearerTokens(text: string, ranges: Range[]): void {
  BEARER.lastIndex = 0
  for (let match = BEARER.exec(text); match; match = BEARER.exec(text)) {
    const [, word = '', token = ''] = match
    if (token.length < MIN_BEARER_LENGTH || !/[0-9]/.test(token)) continue
    ranges.push([match.index + word.length, BEARER.lastIndex])
  }
}

const KEY_BEGIN = /-----BEGIN (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----/g
const KEY_END = /-----END (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----/g

/** PEM private keys, markers included; a truncated key is filtered up to the end of the text. */
function privateKeys(text: string, ranges: Range[]): void {
  if (!text.includes('-----BEGIN ')) return
  KEY_BEGIN.lastIndex = 0
  for (let begin = KEY_BEGIN.exec(text); begin !== null; begin = KEY_BEGIN.exec(text)) {
    KEY_END.lastIndex = KEY_BEGIN.lastIndex
    const closed = KEY_END.exec(text) !== null
    const to = closed ? KEY_END.lastIndex : text.length
    ranges.push([begin.index, to])
    if (!closed) return
    KEY_BEGIN.lastIndex = to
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

/** IBANs in capital letters, in one piece or in groups separated by a single space or hyphen. */
function ibans(text: string, ranges: Range[]): void {
  IBAN_START.lastIndex = 0
  for (let start = IBAN_START.exec(text); start; start = IBAN_START.exec(text)) {
    const { index } = start
    const length = IBAN_LENGTHS.get(start[0].slice(0, 2))
    if (length === undefined) continue
    let iban = ''
    let end = index
    while (iban.length < length) {
      const separated = /[ -]/.test(text.charAt(end)) && iban.length >= 4
      const char = text.charAt(separated ? end + 1 : end)
      if (!IBAN_CHAR.test(char)) break
      iban += char
      end += separated ? 2 : 1
    }
    if (iban.length < length || WORD_CHAR.test(text.charAt(end)) || !hasValidKey(iban)) continue
    ranges.push([index, end])
  }
}

/** Where the secrets with a known format are in a text, in no order; ranges can overlap. */
export function knownSecrets(text: string): Range[] {
  const ranges: Range[] = []
  prefixedTokens(text, ranges)
  bearerTokens(text, ranges)
  privateKeys(text, ranges)
  ibans(text, ranges)
  return ranges
}
