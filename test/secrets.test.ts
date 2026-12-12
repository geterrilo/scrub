import { describe, test } from 'node:test'
import { FILTERED, scrubEventPayload, scrubString } from '../src/index.ts'
import { assert } from './assert.ts'

const F = FILTERED

// Built from parts: nothing in this file looks like a real token to a secret scanner.
const random = (length: number) => 'a1B2c3D4e5F6g7H8i9J0'.repeat(8).slice(0, length)
const join = (...parts: string[]) => parts.join('')
const JWT = [join('ey', 'J', random(20)), join('ey', 'J', random(30)), random(43)].join('.')

const TOKENS: Record<string, string> = {
  'Stripe secret key': join('sk', '_live_', random(24)),
  'Stripe restricted key': join('rk', '_test_', random(24)),
  'Stripe webhook secret': join('wh', 'sec_', random(32)),
  'GitHub token': join('gh', 'p_', random(36)),
  'GitHub app token': join('gh', 's_', random(36)),
  'GitHub fine-grained token': join('github', '_pat_', random(22), '_', random(59)),
  'GitLab token': join('gl', 'pat-', random(20)),
  'AWS access key ID': join('AK', 'IA', random(16).toUpperCase()),
  'AWS temporary key ID': join('AS', 'IA', random(16).toUpperCase()),
  'Google API key': join('AI', 'za', random(35)),
  'Slack token': join('xo', 'xb-', '123456789012-', random(24)),
  'Slack app token': join('xa', 'pp-1-', 'A0123456789-', random(24)),
  'npm token': join('np', 'm_', random(36)),
  'OpenAI key': join('sk', '-proj-', random(48)),
  'OpenAI legacy key': join('sk', '-', random(48)),
  'Anthropic key': join('sk', '-ant-', 'api03-', random(60)),
  'SendGrid key': join('S', 'G.', random(22), '.', random(43)),
  'Errilo token': join('err', 'ilo_', 'MTI.', random(43)),
  'Sentry token': join('snt', 'rys_', random(60)),
  JWT,
}

const pem = (kind: string, body: string) =>
  `-----BEGIN ${kind}-----\n${body}\n-----END ${kind}-----`

describe('secrets with a known format', () => {
  for (const [name, token] of Object.entries(TOKENS)) {
    test(`filters a ${name} anywhere in an event`, () => {
      assert.equal(scrubString(`call failed: ${token}, retrying`), `call failed: ${F}, retrying`)
      const { payload, json } = scrubEventPayload({
        message: `(${token})`,
        extra: { note: token, body: JSON.stringify({ note: [token] }) },
        request: { url: `https://example.com/x/${token}?ref=${token}&ok=1` },
      })
      assert.notInclude(json, token)
      assert.deepEqual(payload, {
        message: `(${F})`,
        extra: { note: F, body: JSON.stringify({ note: [F] }) },
        request: { url: `https://example.com/x/${F}?ref=${F}&ok=1` },
      })
    })
  }

  test('filters a secret after an escaped or URL-encoded character', () => {
    for (const secret of [...Object.values(TOKENS), 'DE89370400440532013000']) {
      for (const before of ['\\n', '\\t', '\\r\\n', '\\u0022', '\\"', '%20', '%22', '%0A', '%0a']) {
        assert.equal(scrubString(`a${before}${secret}`), `a${before}${F}`)
      }
    }
    for (const between of ['\\n', ' "', ' \\"', '%20', '+', '\t']) {
      assert.equal(scrubString(`\\nBearer${between}${random(30)}`), `\\nBearer${between}${F}`)
    }
  })

  test('filters the token after Bearer, and keeps the word', () => {
    assert.equal(scrubString(`sent Bearer ${random(30)} twice`), `sent Bearer ${F} twice`)
    assert.equal(scrubString(`sent bearer ${JWT}`), `sent bearer ${F}`)
    for (const text of [
      'Bearer authentication failed',
      'Bearer authentication-scheme-unsupported',
      'the bearer of 3 tickets',
      'forbearer a1B2c3D4e5F6g7H8i9J0',
    ]) {
      assert.equal(scrubString(text), text)
    }
  })

  test('filters the token after a repeated Bearer', () => {
    for (const words of ['Bearer Bearer ', 'bearer Bearer  bearer ', 'Bearer%20Bearer%20']) {
      assert.equal(scrubString(`sent ${words}${random(30)} ok`), `sent ${words}${F} ok`)
    }
    assert.equal(scrubString('Bearer bearer authentication'), 'Bearer bearer authentication')
    // As before: `bearer+...` is long enough to be the token of the first word.
    assert.equal(scrubString('bearer+bearer+hunter390130261'), `bearer+${F}`)
  })

  test('filters a token glued to another match', () => {
    for (const token of Object.values(TOKENS)) {
      for (const before of ['10.1.2.3', '4111 1111 1111 1111', '2001:db8::1 10.0.0.1']) {
        const scrubbed = scrubString(`a ${before}${token}`)
        assert.equal(scrubbed.replaceAll(F, '').trim(), 'a', scrubbed)
      }
    }
    // The domain of the email reads the first letters of the token.
    for (const name of [
      'GitHub token',
      'Stripe secret key',
      'npm token',
      'Errilo token',
      'Sentry token',
    ]) {
      assert.equal(scrubString(`to jane@example.com${TOKENS[name]} ok`), `to ${F} ok`)
    }
    const withUnderscore = [
      join('AI', 'za', random(10), '_', random(24)),
      join('sk', '-ant-', 'api03-', random(60), '_', random(30)),
      [
        join('ey', 'J', random(40)),
        join('ey', 'J', random(150)),
        join(random(20), '_', random(22)),
      ].join('.'),
    ]
    for (const token of withUnderscore) {
      assert.equal(scrubString(`to jane@example.com${token} ok`), `to ${F} ok`)
    }
    assert.equal(scrubString('jane@example.com_backup'), `${F}_backup`)
  })

  test('filters a private key and an IBAN encoded for a URL, outside of a parameter', () => {
    const key = encodeURIComponent(pem('RSA PRIVATE KEY', random(64)))
    for (const secret of [
      key,
      key.replaceAll('%20', '+'),
      'FR14%202004%201010%200505%200001%203M02%20606',
      'DE89+3704+0044+0532+0130+00',
    ]) {
      assert.equal(scrubString(`a ${secret} b`), `a ${F} b`)
      assert.equal(
        scrubString(`https://example.com/x/${secret}?ok=1`),
        `https://example.com/x/${F}?ok=1`,
      )
    }
  })

  test('an encoded marker does not close a private key that begins in clear', () => {
    const key = `-----BEGIN PRIVATE KEY-----${random(20)}-----END+PRIVATE+KEY-----`
    assert.equal(scrubString(`a ${key} still the key`), `a ${F}`)
    assert.equal(scrubString(`-----BEGIN%20PRIVATE%20KEY-----x ${key} still the key`), F)
  })

  test('filters a PEM private key, truncated or not, and keeps a certificate', () => {
    for (const kind of ['PRIVATE KEY', 'RSA PRIVATE KEY', 'OPENSSH PRIVATE KEY']) {
      const key = pem(kind, random(64))
      assert.equal(scrubString(`a ${key} b ${key} c`), `a ${F} b ${F} c`)
      assert.equal(scrubString(`a ${key.slice(0, 60)}`), `a ${F}`)
      assert.equal(scrubString(`a ${key.replaceAll('\n', '\\n')} b`), `a ${F} b`)
    }
    const pgp = pem('PGP PRIVATE KEY BLOCK', random(64))
    assert.equal(scrubString(pgp), F)
    const certificate = pem('CERTIFICATE', random(64))
    assert.equal(scrubString(certificate), certificate)
  })

  test('filters an IBAN, in one piece or in groups', () => {
    // Examples of the IBAN registry.
    for (const iban of [
      'FR1420041010050500013M02606',
      'DE89370400440532013000',
      'GB29NWBK60161331926819',
      'BE68539007547034',
      'NO9386011117947',
      'CH9300762011623852957',
      'ES9121000418450200051332',
      'IT60X0542811101000000123456',
      'NL91ABNA0417164300',
      'PT50000201231234567890154',
      'MT84MALT011000012345MTLCAST001S',
    ]) {
      const groups = iban.match(/.{1,4}/g) ?? []
      for (const written of [iban, groups.join(' '), groups.join('-')]) {
        assert.equal(scrubString(`IBAN ${written}, OK`), `IBAN ${F}, OK`)
        assert.equal(scrubString(`${written} PAID 12`), `${F} PAID 12`)
      }
    }
  })

  test('keeps what only looks like a secret', () => {
    for (const text of [
      'commit 3f2a9c1e5b7d4e8a9c1d2b6f8a0e4d7112345678',
      'id 3f2a9c1e-5b7d-4e8a-9c1d-2b6f8a0e4d71',
      'div.sk-folding-cube.sk-cube-grid-animation',
      'import npm_lifecycle_event from npm_config_user_agent',
      join('pk', '_live_', random(24)),
      'AKIA and ASIA are prefixes',
      'errilo_config.production_settings_loader',
      'errilo_api.get_project_settings_handler',
      'eyJ is how a JWT starts',
      'GitHub tokens start with ghp_',
      // Wrong key, wrong length, unknown country, lower case, inside a word.
      'DE88370400440532013000',
      'DE8937040044053201300',
      'ZZ89370400440532013000',
      'de89370400440532013000',
      'XDE89370400440532013000',
      'FR76 is the start of an IBAN',
    ]) {
      assert.equal(scrubString(text), text)
    }
  })

  test('still filters what surrounds a secret', () => {
    const token = TOKENS['GitHub token'] as string
    assert.equal(scrubString(`${token}@example.com`), F)
    assert.equal(scrubString(`a@${token}`), F)
    assert.equal(scrubString(`${JWT}10.1.2.3 and ${token}`), `${F} and ${F}`)
    assert.equal(scrubString(`token=${token} jane@example.com`), `token=${F} ${F}`)
    assert.equal(scrubString(`${token}, 4111 1111 1111 1111, 10.0.0.1`), `${F}, ${F}, ${F}`)
    // An IBAN and a card that overlap: nothing of either is left.
    assert.equal(scrubString('a DE89 3704 0044 0532 0130 00 4111 1111 1111 1111 b'), `a ${F} b`)
  })

  test('stays fast on texts made to exhaust the rules', () => {
    const size = 1_000_000
    for (const part of [
      'eyJ',
      'eyJaaaaaa.',
      'eyJaaaaaa.eyJ',
      'sk_live_',
      'ghp_',
      'SG.',
      'Bearer ',
      'bearer a1',
      '-----BEGIN ',
      '-----BEGIN PRIVATE KEY-----',
      '-----BEGIN A B C ',
      'DE89 ',
      'DE89',
      'whsec_/',
      'errilo_a.',
      'bearer+',
      'Bearer%20',
      'bearer bearer\\n',
      'a@ghp_',
      'a@b.eyJ_',
      'a@eyJeyJeyJ',
      `a@${'eyJ'.repeat(170)}_${'x'.repeat(20_000)} `,
      '10.0.0.1eyJaaaaaa.',
      '10.0.0.1_',
      '-----BEGIN%20',
      'DE89%20',
      'DE89+',
    ]) {
      const text = part.repeat(Math.ceil(size / part.length))
      const started = performance.now()
      assert.isString(scrubString(text))
      assert.isBelow(performance.now() - started, 2000, part)
    }
  })
})
