import { describe, test } from 'node:test'
import {
  FILTERED,
  isSensitiveKey,
  MAX_SCRUB_NODES,
  scrubEvent,
  scrubEventPayload,
  scrubFeedbackPayload,
  scrubString,
  TRUNCATED,
} from '../src/index.ts'
import { assert } from './assert.ts'

const F = FILTERED

// Free access to the scrubbed result in the assertions.
type Json = Record<string, any>

const scrub = (event: Record<string, unknown>) => scrubEvent(event) as Json

describe('scrubEvent', () => {
  test('filters sensitive key names, at any depth, whatever the case', () => {
    const input = {
      message: 'ok',
      extra: {
        Password: 'a',
        nested: {
          deep: [{ apiKey: 'b', api_key: 'c', 'X-AUTH-TOKEN': 'd', credit_card: { n: 1 } }],
        },
        sessionId: 'e',
        refresh_token: 'f',
        csrfmiddlewaretoken: 'g',
        accesstoken: 'h',
        ACCESSTOKEN: 'i',
        clientsecret: 'j',
        pass: 'k',
        PIN: 'l',
        otp: 'm',
        sid: 'n',
        passcode: 'o',
        motdepasse: 'p',
        Passwort: 'q',
        author: 'kept',
        authority: 'kept',
        count: 3,
      },
    }
    assert.deepEqual(scrub(input).extra, {
      Password: F,
      nested: { deep: [{ apiKey: F, api_key: F, 'X-AUTH-TOKEN': F, credit_card: F }] },
      sessionId: F,
      refresh_token: F,
      csrfmiddlewaretoken: F,
      accesstoken: F,
      ACCESSTOKEN: F,
      clientsecret: F,
      pass: F,
      PIN: F,
      otp: F,
      sid: F,
      passcode: F,
      motdepasse: F,
      Passwort: F,
      author: 'kept',
      authority: 'kept',
      count: 3,
    })
    // The input is not changed.
    assert.equal(input.extra.Password, 'a')
    assert.isTrue(isSensitiveKey('SessionID'))
    assert.isTrue(isSensitiveKey('XSRFToken'))
    assert.isFalse(isSensitiveKey('event_id'))

    // Pair [name, value] with a sensitive name, in any zone.
    const pairs = scrub({
      extra: {
        form: [
          ['password', 'x'],
          ['page', '1'],
          ['token', 1, 2],
        ],
      },
    })
    assert.deepEqual(pairs.extra.form, [
      ['password', F],
      ['page', '1'],
      ['token', 1, 2],
    ])
  })

  test('filters sensitive headers (object or pairs) and the cookies of request', () => {
    const asObject = scrub({
      request: {
        method: 'GET',
        headers: {
          Authorization: 'Bearer abc',
          'proxy-authorization': 'x',
          COOKIE: 'a=b',
          'Set-Cookie': 'a=b',
          'X-Api-Key': 'k',
          'X-CSRF-Token': 't',
          'User-Agent': 'curl',
        },
        cookies: { a: 'b' },
      },
    })
    assert.deepEqual(asObject.request, {
      method: 'GET',
      headers: {
        Authorization: F,
        'proxy-authorization': F,
        COOKIE: F,
        'Set-Cookie': F,
        'X-Api-Key': F,
        'X-CSRF-Token': F,
        'User-Agent': 'curl',
      },
      cookies: F,
    })

    const asPairs = scrub({
      request: {
        headers: [
          ['Authorization', 'Bearer abc'],
          ['Cookie', 'a=b'],
          ['Accept', 'text/html'],
        ],
        cookies: 'a=b; c=d',
      },
    })
    assert.deepEqual(asPairs.request, {
      headers: [
        ['Authorization', F],
        ['Cookie', F],
        ['Accept', 'text/html'],
      ],
      cookies: F,
    })
  })

  test('filters sensitive values of query strings, URLs and request.data', () => {
    const request = scrub({
      request: {
        url: 'https://bob:secret@example.com/a?x=1&token=abc&Api_Key=z#access_token=q&k=1',
        query_string: 'a=1&password=hunter2;token=y&b=2&flag',
      },
    }).request
    assert.equal(
      request.url,
      `https://${F}@example.com/a?x=1&token=${F}&Api_Key=${F}#access_token=${F}&k=1`,
    )
    assert.equal(request.query_string, `a=1&password=${F};token=${F}&b=2&flag`)

    const other = scrub({
      request: {
        query_string: { a: '1', secret: 'x' },
        url: '/relative?sessionid=1&a=2',
      },
    }).request
    assert.deepEqual(other.query_string, { a: '1', secret: F })
    assert.equal(other.url, `/relative?sessionid=${F}&a=2`)

    const pairs = scrub({
      request: {
        query_string: [
          ['a', '1'],
          ['token', 'x'],
        ],
      },
    }).request
    assert.deepEqual(pairs.query_string, [
      ['a', '1'],
      ['token', F],
    ])

    // URL outside of `request`: breadcrumb, extra, transaction.
    const elsewhere = scrub({
      breadcrumbs: { values: [{ data: { url: 'https://api.test/x?a=1&token=abc' } }] },
      extra: { callback: 'https://u:p@host.test/cb?code=1&session=zz' },
      transaction: '/pay?card_number=1&page=2',
    })
    assert.equal(elsewhere.breadcrumbs.values[0].data.url, `https://api.test/x?a=1&token=${F}`)
    assert.equal(elsewhere.extra.callback, `https://${F}@host.test/cb?code=1&session=${F}`)
    assert.equal(elsewhere.transaction, `/pay?card_number=${F}&page=2`)

    // request.data: URL-encoded string, serialized JSON, text, object.
    assert.equal(
      scrub({ request: { data: 'user=bob&password=hunter2&note=a@b.fr' } }).request.data,
      `user=bob&password=${F}&note=${F}`,
    )
    const json = scrub({
      request: {
        data: '{"login":{"Password":"hunter2","ok":1},"mail":"a@b.fr","n":"ip 10.0.0.1"}',
      },
    }).request.data
    assert.deepEqual(JSON.parse(json), { login: { Password: F, ok: 1 }, mail: F, n: `ip ${F}` })
    assert.equal(scrub({ request: { data: 'text for a@b.fr' } }).request.data, `text for ${F}`)
    assert.equal(scrub({ request: { data: '{not json a@b.fr' } }).request.data, `{not json ${F}`)
    assert.deepEqual(scrub({ request: { data: { password: 'x', a: 'b@c.fr' } } }).request.data, {
      password: F,
      a: F,
    })
  })

  test('replaces emails, IPs and Luhn card numbers in every string, the rest of the text is kept', () => {
    const out = scrub({
      message:
        'Failure for jean.dupont+x@example.co.uk from 192.168.1.20 and 2001:db8::ff00:42:8329.',
      transaction: 'GET /u/a@b.fr',
      culprit: 'card 4111111111111111',
      server_name: 'host 10.1.2.3',
      logger: 'a@b.fr',
      unknown_field: { x: 'a@b.fr' },
      spans: [{ description: 'select 8.8.8.8' }],
      extra: {
        card: 'Card 4111 1111 1111 1111 refused',
        dashed: '4111-1111-1111-1111',
        plain: '4111111111111111',
        noLuhn: '4111 1111 1111 1112',
        embedded: 'date 2024-01-01 4111111111111111 end',
        loopback: 'address [::1]:8080',
        local: 'a@localhost',
        time: 'at 12:30:45, version 1.2.3, 300.1.1.1',
        // A key name exempt at the root or in a frame is not exempt elsewhere.
        environment: 'a@b.fr',
        filename: 'a@b.fr',
        release: '1.2.3.4',
      },
      breadcrumbs: { values: [{ message: 'mail to a@b.fr', data: { ip: '10.0.0.1' } }] },
      contexts: { c: { note: 'x@y.com' } },
      tags: { who: 'a@b.fr' },
      exception: {
        values: [
          {
            value: 'bad 8.8.8.8',
            stacktrace: { frames: [{ vars: { note: 'q@w.org' }, function: 'a@b.fr' }] },
          },
        ],
      },
      threads: { values: [{ stacktrace: { frames: [{ vars: { n: 'q@w.org' } }] } }] },
    })

    assert.equal(out.message, `Failure for ${F} from ${F} and ${F}.`)
    assert.equal(out.transaction, `GET /u/${F}`)
    assert.equal(out.culprit, `card ${F}`)
    assert.equal(out.server_name, `host ${F}`)
    assert.equal(out.logger, F)
    assert.deepEqual(out.unknown_field, { x: F })
    assert.equal(out.spans[0].description, `select ${F}`)
    assert.deepEqual(out.extra, {
      card: `Card ${F} refused`,
      dashed: F,
      plain: F,
      noLuhn: '4111 1111 1111 1112',
      embedded: `date 2024-01-01 ${F} end`,
      loopback: `address [${F}]:8080`,
      local: F,
      time: 'at 12:30:45, version 1.2.3, 300.1.1.1',
      environment: F,
      filename: F,
      release: F,
    })
    assert.equal(out.breadcrumbs.values[0].message, `mail to ${F}`)
    assert.equal(out.breadcrumbs.values[0].data.ip, F)
    assert.equal(out.contexts.c.note, F)
    assert.equal(out.tags.who, F)
    const exception = out.exception.values[0]
    assert.equal(exception.value, `bad ${F}`)
    assert.equal(exception.stacktrace.frames[0].vars.note, F)
    assert.equal(out.threads.values[0].stacktrace.frames[0].vars.n, F)
  })

  test('keeps UUIDs whole, even when their digits pass Luhn', () => {
    for (const uuid of [
      '5d480a48-0355-4209-8162-1795b771e5e8',
      '6db6694d-1363-4484-8452-21962d8c7d14',
      '6DB6694D-1363-4484-8452-21962D8C7D14',
    ]) {
      for (const text of [
        uuid,
        `compat ${uuid}`,
        `order "${uuid}", attempt 2`,
        `${uuid} ${uuid}`,
        `https://shop.example/orders/${uuid}?step=2`,
        `https://shop.example/orders?id=${uuid}&step=2`,
      ]) {
        assert.equal(scrubString(text), text)
        assert.equal(scrub({ message: text }).message, text)
      }
    }
  })

  test('keeps many random UUIDs whole', () => {
    // mulberry32, from a fixed seed: the same UUIDs on every run.
    let state = 9
    const random = () => {
      state = (state + 0x6d2b79f5) | 0
      let mixed = Math.imul(state ^ (state >>> 15), state | 1)
      mixed ^= mixed + Math.imul(mixed ^ (mixed >>> 7), mixed | 61)
      return ((mixed ^ (mixed >>> 14)) >>> 0) / 2 ** 32
    }
    const hex = (length: number) =>
      Array.from({ length }, () => Math.floor(random() * 16).toString(16)).join('')
    for (let i = 0; i < 50_000; i++) {
      const version = 1 + (i % 8)
      const variant = '89ab'.charAt(Math.floor(random() * 4))
      const uuid = `${hex(8)}-${hex(4)}-${version}${hex(3)}-${variant}${hex(3)}-${hex(12)}`
      assert.equal(scrubString(`compat ${uuid} end`), `compat ${uuid} end`)
    }
  })

  test('filters a card number next to a UUID, or that only looks like a part of one', () => {
    const cards = ['4111111111111111', '4111 1111 1111 1111', '4111-1111-1111-1111']
    const uuids = [
      '5d480a48-0355-4209-8162-1795b771e5e8',
      // Only digits; the last group and `4111` pass Luhn together.
      '12345678-1234-4123-8123-000000000008',
    ]
    for (const card of cards) {
      assert.equal(scrubString(card), F)
      for (const uuid of uuids) {
        for (const separator of [' ', ', ', '/', ':', '_']) {
          assert.equal(scrubString(card + separator + uuid), F + separator + uuid)
          assert.equal(scrubString(uuid + separator + card), uuid + separator + F)
        }
      }
      // Glued by a hyphen: not a UUID any more, the card number is searched everywhere.
      assert.notInclude(scrubString(`${card}-${uuids[0]}`), '1111')
      assert.notInclude(scrubString(`${uuids[0]}-${card}`), '1111')
    }
    // The groups of a UUID, but not its variant.
    assert.equal(scrubString('aaaaaaaa-4111-1111-1111-1111aaaaaaaa'), `aaaaaaaa-${F}aaaaaaaa`)
  })

  test('applies the other rules to a UUID and around it, and needs a UUID with nothing glued', () => {
    const uuid = '5d480a48-0355-4209-8162-1795b771e5e8'
    assert.equal(scrubString(`token=${uuid}`), `token=${F}`)
    assert.equal(scrubString(`${uuid}@example.com`), F)
    assert.equal(scrubString(`${uuid} 192.168.1.20`), `${uuid} ${F}`)
    assert.equal(scrub({ extra: { session_id: uuid } }).extra.session_id, F)
    // A letter, a digit or a hyphen glued to it: not a UUID.
    for (const glued of [`x${uuid}`, `${uuid}0`, `-${uuid}`, `${uuid}-`]) {
      assert.include(scrubString(glued), F)
    }
  })

  test('keeps a user.id made of digits only, even when it passes Luhn', () => {
    for (const id of ['123456789012345671', '4111111111111111', 4111111111111111, 42]) {
      assert.deepEqual(scrub({ user: { id } }).user, { id })
      assert.deepEqual(scrubFeedbackPayload({ user: { id } }).payload.user, { id })
    }
  })

  test('applies every rule to a user.id that is not made of digits only', () => {
    for (const id of [
      'jane@example.com',
      '203.0.113.9',
      '2001:db8::1',
      '4111-1111-1111-1111',
      '4111 1111 1111 1111',
      -4111111111111111,
    ]) {
      assert.deepEqual(scrub({ user: { id } }).user, { id: F })
    }
    assert.equal(scrub({ user: { id: 'user 4111111111111111' } }).user.id, `user ${F}`)
    // Only the value itself is exempt, not what it holds.
    for (const id of [
      ['4111111111111111'],
      { id: '4111111111111111' },
      '{"id":"4111111111111111"}',
      '"4111111111111111"',
    ]) {
      assert.notInclude(JSON.stringify(scrub({ user: { id } })), '4111')
    }
  })

  test('filters a card number anywhere else than in user.id, even under the same names', () => {
    for (const card of ['4111111111111111', 4111111111111111]) {
      const user = { id: card }
      const out = scrub({
        id: card,
        user: { username: card, ID: card, data: user },
        tags: { id: card, 'user.id': card },
        extra: { user },
        contexts: { user },
        request: { data: { user } },
        message: `user.id ${card}`,
      })
      assert.notInclude(JSON.stringify(out), '4111')
      // Not the `user` object of an event.
      assert.notInclude(JSON.stringify(scrub({ user: [user] })), '4111')
      assert.notInclude(JSON.stringify(scrub({ user: JSON.stringify(user) })), '4111')
    }
  })

  test('filters the APP_KEY of Laravel by its name, at any depth', () => {
    assert.isTrue(isSensitiveKey('APP_KEY'))
    assert.isTrue(isSensitiveKey('appKey'))
    assert.isTrue(isSensitiveKey('WHATSAPP_KEY'))
    assert.isFalse(isSensitiveKey('MAP_KEY'))
    assert.isFalse(isSensitiveKey('keyboard'))
    const out = scrub({ contexts: { config: { APP_KEY: 'anything', APP_NAME: 'errilo' } } })
    assert.deepEqual(out.contexts.config, { APP_KEY: F, APP_NAME: 'errilo' })
  })

  test('filters a key in the Laravel format (base64: and 44 characters) anywhere in a text', () => {
    // Real output of `php artisan key:generate`: 32 bytes, 44 characters with one `=`.
    const key = 'base64:2f2UEq0nQ1j6sY9mXw3kZr8tLb5cVd7hNa4PoIu1GgE='
    const escaped = 'base64:2f2UEq0nQ1j6sY9mXw3kZr8tLb5cVd7hNa4PoIu1G\\/E=' // `json_encode` escapes `/`
    const aes128 = 'base64:2f2UEq0nQ1j6sY9mXw3kZw==' // AES-128: 16 bytes
    const out = scrub({
      message: `Encryption failed with ${key}, trying again`,
      extra: { note: `key:${key}`, short: 'base64:abc=', joined: `x${key}`, next: `${key}A` },
    })
    assert.equal(out.message, `Encryption failed with ${F}, trying again`)
    assert.equal(out.extra.note, `key:${F}`)
    assert.equal(scrub({ message: `k ${escaped} ${aes128}` }).message, `k ${F} ${F}`)
    // Not a key: too short, or next to other base64 characters.
    assert.equal(out.extra.short, 'base64:abc=')
    assert.equal(out.extra.joined, `x${key}`)
    assert.equal(out.extra.next, `${key}A`)
  })

  test('does not scan structural paths (grouping, symbolication, version)', () => {
    const input = {
      event_id: 'a1c3b1ce91b043c2b54a1a98e7a64686',
      level: 'error',
      platform: 'node',
      release: '1.2.3.4',
      dist: '4111111111111111',
      environment: 'a@b.fr',
      timestamp: '2024-01-01T12:00:00.000Z',
      sdk: { name: 'x', version: '1.2.3.4' },
      modules: { 'a@b.fr': '1.2.3.4' },
      fingerprint: ['1.2.3.4'],
      debug_meta: { images: [{ type: 'sourcemap', code_file: 'https://a@b.fr/x.js' }] },
      exception: {
        values: [
          {
            type: 'a@b.fr',
            module: 'x@y.com',
            mechanism: { type: 'generic', description: '1.2.3.4' },
            stacktrace: {
              frames: [
                {
                  filename: 'app@1.2.3.4/a.js',
                  abs_path: 'https://h.fr/a@b.js',
                  function: 'f@1.2.3.4',
                  module: 'x@y.com',
                  context_line: 'const mail = "a@b.fr"',
                  pre_context: ['1.2.3.4'],
                  lineno: 3,
                },
              ],
            },
          },
        ],
      },
    }
    assert.deepEqual(scrubEvent(input), input)
  })

  test('filters name/value pairs of free text, whatever the separator, quotes and blocks', () => {
    const cases: [string, string][] = [
      ['password: hunter2', `password: ${F}`],
      ['password:hunter2', `password:${F}`],
      ['api_key: abc123', `api_key: ${F}`],
      ['X-Api-Key: abc123', `X-Api-Key: ${F}`],
      ['x-auth-token: abc', `x-auth-token: ${F}`],
      ['client_secret:abc', `client_secret:${F}`],
      ["password: 'abc'", `password: '${F}'`],
      ['token = abc', `token = ${F}`],
      ['password = "abc"', `password = "${F}"`],
      ['password=  hunter2 end', `password=  ${F} end`],
      ['password\t=\tabc', `password\t=\t${F}`],
      ['password => hunter2', `password => ${F}`],
      ['password%3Dabc&x=1', `password%3D${F}&x=1`],
      ['PASSWORD%3adef', `PASSWORD%3a${F}`],
      ['{password: "abc", n: 1}', `{password: "${F}", n: 1}`],
      // Block values: never left in clear.
      ['token=[ABC123] end', `token=${F} end`],
      ['password={x}', `password=${F}`],
      ['password=[hunter2,foo]', `password=${F}`],
      ['secret:[1,2] end', `secret:${F} end`],
      ['secret={"a":1} end', `secret=${F} end`],
      ['{"token":["abc"]} end', `{"token":${F}} end`],
      ['token=[ABC', `token=${F}`],
      // Headers: up to the end of the line.
      ['Authorization: Bearer xyz\nHost: a', `Authorization: ${F}\nHost: a`],
      ['Authorization=Bearer abc def', `Authorization=${F}`],
      ['Cookie: a=b; c=d\nx: 1', `Cookie: ${F}\nx: 1`],
      ['Set-Cookie: sid=1; Path=/', `Set-Cookie: ${F}`],
      ['Proxy-Authorization: Basic abc', `Proxy-Authorization: ${F}`],
      // Escaped quotes, and JSON encoded twice.
      ['{\\"token\\": \\"abc\\"}', `{\\"token\\": \\"${F}\\"}`],
      ['x \\"password\\":\\"abc\\" y', `x \\"password\\":\\"${F}\\" y`],
      // Whole words only, texts without a value.
      ['bypass: true, author: bob, authority=x', 'bypass: true, author: bob, authority=x'],
      ['password: ', 'password: '],
    ]
    for (const [input, expected] of cases) {
      assert.equal(scrub({ message: input }).message, expected, input)
    }

    const double = scrub({
      extra: { body: JSON.stringify(JSON.stringify({ password: 'x', ok: 1 })) },
    })
    assert.deepEqual(JSON.parse(JSON.parse(double.extra.body)), { password: F, ok: 1 })
  })

  test('scrubs key names, card numbers sent as numbers and { name, value } pairs', () => {
    const out = scrub({
      extra: {
        'john@x.com': 1,
        '1.2.3.4': 'a',
        '4111111111111111': 'y',
        ok: 'z',
        n: 4111111111111111,
        m: 1234567890123,
        float: 1.5,
        headers: [
          { name: 'Authorization', value: 'Bearer abc' },
          { field: 'password', value: 'abc', other: 'visible' },
          { key: 'page', value: 'visible' },
        ],
      },
      tags: { 'john@x.com': 'a' },
    })
    assert.deepEqual(Object.keys(out.extra).slice(0, 4), [F, `${F}#2`, `${F}#3`, 'ok'])
    assert.deepEqual(Object.values(out.extra).slice(0, 3), [1, 'a', 'y'])
    assert.equal(out.extra.n, F)
    assert.equal(out.extra.m, 1234567890123)
    assert.equal(out.extra.float, 1.5)
    assert.deepEqual(out.extra.headers, [
      { name: 'Authorization', value: F },
      { field: 'password', value: F, other: 'visible' },
      { key: 'page', value: 'visible' },
    ])
    assert.deepEqual(out.tags, { [F]: 'a' })
  })

  test('filters encoded values and the credentials of any URL, and keeps unchanged JSON as is', () => {
    const out = scrub({
      request: {
        query_string:
          'q=john.doe%40gmail.com&card=4111%201111%201111%201111&c2=4111+1111+1111+1111&ip=2001%3Adb8%3A%3A1&ok=a%20b',
        data: 'mail=a%40b.fr&ok=1',
      },
      extra: {
        url: 'https://h/x?q=john.doe%40gmail.com&ok=1',
        postgres: 'postgres://app:Pa$$w0rd!@db:5432/x',
        redis: 'redis://:s3cr3t!@host:6379',
        amqp: 'amqp://guest:gu#est@host',
        percent: 'postgres://app:Pa!ss%word@db:5432/x?sslmode=1',
        inline: 'connection to postgres://app:pw@db/x failed',
        body: '{"n":12345678901234567890,"a":"b"}',
        spaced: '{ "n": 1,   "a": "b" }',
      },
    })
    assert.equal(out.request.query_string, `q=${F}&card=${F}&c2=${F}&ip=${F}&ok=a%20b`)
    assert.equal(out.request.data, `mail=${F}&ok=1`)
    const asObject = scrub({
      request: { query_string: { q: 'john.doe%40gmail.com', ok: 'a%20b' } },
    })
    assert.deepEqual(asObject.request.query_string, { q: F, ok: 'a%20b' })
    assert.equal(out.extra.url, `https://h/x?q=${F}&ok=1`)
    assert.equal(out.extra.postgres, `postgres://${F}@db:5432/x`)
    assert.equal(out.extra.redis, `redis://${F}@host:6379`)
    assert.equal(out.extra.amqp, `amqp://${F}@host`)
    assert.equal(out.extra.percent, `postgres://${F}@db:5432/x?sslmode=1`)
    assert.equal(out.extra.inline, `connection to postgres://${F}@db/x failed`)
    assert.equal(out.extra.body, '{"n":12345678901234567890,"a":"b"}')
    assert.equal(out.extra.spaced, '{ "n": 1,   "a": "b" }')
  })

  test('evaluates a huge key name in bounded time', () => {
    const huge = 'A'.repeat(1 << 20)
    const started = Date.now()
    assert.isFalse(isSensitiveKey(huge))
    assert.isTrue(isSensitiveKey(`password${huge}`))
    assert.isTrue(isSensitiveKey(`${huge}Token`))
    const out = scrub({ extra: { [huge]: 1, [`${huge}@x.fr`]: 2 } })
    assert.lengthOf(Object.keys(out.extra), 2)
    // Wide margin: without a bound, this test takes minutes.
    assert.isBelow(Date.now() - started, 2000)
  })

  test('filters IPv6 after a prefix, values encoded in JSON and XML or HTML tags', () => {
    const out = scrub({
      message: 'ip:2001:db8::1 from:fe80::1: std::string Foo::bar 12:30:45 [::1]:8080',
      request: {
        query_string: 'variables=%7B%22password%22%3A%22hunter2%22%7D&ok=1',
        data: 'payload=%7B%22Authorization%22%3A%22Bearer+x%22%7D',
      },
      extra: {
        xml: '<user><password>hunter2</password><name>bob</name></user>',
        attrs: '<input name="password" type="text" value="hunter2">',
        attrs2: '<input value="hunter2" id=\'api_key\'/> <input type="text" value="visible">',
        attr: '<input csrf_token="abc" class="c">',
        stray: 'a < b and c > d <<< >>> <p',
        php: { phpsessid: 'x', JSESSIONID: 'y', sessid: 'z' },
      },
    })
    assert.equal(out.message, `ip:${F} from:${F}: std::string Foo::bar 12:30:45 [${F}]:8080`)
    assert.equal(out.request.query_string, `variables=${F}&ok=1`)
    assert.equal(out.request.data, `payload=${F}`)
    assert.equal(out.extra.xml, `<user><password>${F}</password><name>bob</name></user>`)
    assert.equal(out.extra.attrs, `<input name="password" type="text" value="${F}">`)
    assert.equal(
      out.extra.attrs2,
      `<input value="${F}" id='api_key'/> <input type="text" value="visible">`,
    )
    assert.equal(out.extra.attr, `<input csrf_token="${F}" class="c">`)
    assert.equal(out.extra.stray, 'a < b and c > d <<< >>> <p')
    assert.deepEqual(out.extra.php, { phpsessid: F, JSESSIONID: F, sessid: F })
  })

  test('never throws and stays fast on payloads made to exhaust the scrubbing', () => {
    const timed = (label: string, run: () => void) => {
      const started = Date.now()
      run()
      assert.isBelow(Date.now() - started, 2000, label)
    }

    // Tens of thousands of keys that collide once scrubbed.
    const collisions: Record<string, number> = {}
    for (let i = 0; i < 60_000; i++) collisions[`${i}@a`] = i
    timed('key collisions', () => {
      const keys = Object.keys(scrub({ extra: collisions }).extra)
      // The root, `extra` and 60,000 keys use the budget; the values that fit are kept, the rest is dropped.
      assert.lengthOf(keys, MAX_SCRUB_NODES - 60_002 + 1)
      assert.equal(new Set(keys).size, keys.length)
      assert.include(keys, TRUNCATED)
      assert.include(keys, F)
      assert.include(keys, `${F}#2`)
    })

    // A very long run of groups of digits.
    timed('card numbers', () => {
      const out = scrub({ message: '1 '.repeat(524_288) }).message as string
      assert.isString(out)
    })

    // Very long runs of UUIDs, and of what is almost one.
    for (const part of [
      '5d480a48-0355-4209-8162-1795b771e5e8 ',
      '5d480a48-0355-4209-8162-1795b771e5e8-',
      '5d480a48-0355-4209-8162-1795b771e5e',
      '5d480a48-0355-4209-8162-',
      '12345678-',
      '00000000-0000-4000-8000-000000000000',
    ]) {
      timed(`UUIDs: ${part}`, () => {
        assert.isString(scrub({ message: part.repeat(Math.ceil(1_000_000 / part.length)) }).message)
      })
    }

    // JSON too deep for the stack, in a string.
    timed('deep JSON', () => {
      const deepArray = '['.repeat(5000) + ']'.repeat(5000)
      assert.isString(scrub({ extra: { body: deepArray } }).extra.body)
      assert.isString(scrub({ request: { data: deepArray } }).request.data)
      const deepObject = `${'{"a":'.repeat(5000)}1${'}'.repeat(5000)}`
      assert.isString(scrub({ extra: { body: deepObject } }).extra.body)
      const unterminated = `${'<a '.repeat(300_000)}<`
      assert.isString(scrub({ message: unterminated }).message)
      assert.isString(scrub({ message: '<'.repeat(500_000) }).message)
    })
  })

  test('frames keep filename and abs_path, except sensitive query parameters', () => {
    const out = scrub({
      exception: {
        values: [
          {
            stacktrace: {
              frames: [
                { filename: 'app.js?v=1&token=Z', abs_path: 'https://u:p@h.fr/a@b.js?sid=1' },
              ],
            },
          },
        ],
      },
    })
    assert.deepEqual(out.exception.values[0].stacktrace.frames[0], {
      filename: `app.js?v=1&token=${F}`,
      abs_path: `https://${F}@h.fr/a@b.js?sid=${F}`,
    })
  })

  test('filters email keys everywhere, user.ip_address is kept', () => {
    const out = scrub({
      user: {
        id: '42',
        username: 'a@b.fr',
        Email: 'jean@example.com',
        email_address: 'x',
        ip_address: '203.0.113.9',
        password: 'x',
        data: { contact: 'c@d.fr', userEmail: 'y' },
      },
      extra: { mail: 'z', contactEmail: 'z' },
    })
    assert.deepEqual(out.user, {
      id: '42',
      username: F,
      Email: F,
      email_address: F,
      ip_address: '203.0.113.9',
      password: F,
      data: { contact: F, userEmail: F },
    })
    assert.deepEqual(out.extra, { mail: F, contactEmail: F })
  })

  test('bounds: very deep or very wide payload, without exception nor stack overflow', () => {
    let deep: unknown = 'secret@example.com'
    for (let i = 0; i < 10_000; i++) deep = { a: deep }
    const serialized = JSON.stringify(scrubEvent({ extra: deep as Record<string, unknown> }))
    assert.notInclude(serialized, 'secret@example.com')
    assert.include(serialized, F)

    const wide: Record<string, string> = {}
    for (let i = 0; i < 200_000; i++) wide[`k${i}`] = `v${i}`
    const result = scrub({ extra: wide }).extra as Record<string, string>
    const values = Object.values(result)
    // The key names (with digits here) use the budget before the values: all is dropped, only the marker stays.
    assert.deepEqual(values, [TRUNCATED])
    assert.notInclude(values, F)
    assert.equal(values.at(-1), TRUNCATED)

    // The JSON of request.data shares the same limit.
    const huge = JSON.stringify(Array.from({ length: 150_000 }, () => 'x'))
    const data = scrub({ request: { data: huge } }).request.data as string
    assert.include(data, TRUNCATED)
    assert.notInclude(data, F)

    const proto = scrub(JSON.parse('{"__proto__":{"token":"x"},"message":"m"}'))
    assert.isUndefined((proto as { token?: string }).token)
    assert.equal(proto.message, 'm')
  })

  test('handles a giant string without a match', () => {
    for (const message of [
      '@'.repeat(300_000),
      'a'.repeat(900_000),
      '1 '.repeat(400_000),
      ':1'.repeat(400_000),
    ]) {
      assert.isString(scrub({ message }).message)
    }
  })

  test('keeps N.0.0.0 network addresses (Chromium versions), filters host addresses', () => {
    const userAgent =
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    const result = scrub({
      message: 'Chrome/131.0.0.0 Edg/131.0.0.0 0.0.0.0 then 10.0.0.1 81.0.0.12 203.0.113.9',
      request: {
        headers: { 'User-Agent': userAgent, 'X-Forwarded-For': '192.168.1.20, 10.0.0.1' },
      },
    })
    assert.equal(result.message, `Chrome/131.0.0.0 Edg/131.0.0.0 0.0.0.0 then ${F} ${F} ${F}`)
    assert.equal(result.request.headers['User-Agent'], userAgent)
    assert.equal(result.request.headers['X-Forwarded-For'], `${F}, ${F}`)
  })
})

describe('scrubFeedbackPayload', () => {
  test('scrubs like an event, except the contact fields and identifiers of the feedback', () => {
    const received = {
      type: 'feedback',
      contexts: {
        feedback: {
          message: 'write to bob@example.com',
          contact_email: 'jane@example.com',
          name: 'Jane',
          associated_event_id: '4111111111111111',
          replay_id: 'abcdef0123456789',
          source: 'widget',
          url: 'https://app.example.com/page',
        },
      },
      extra: { password: 'secret' },
    }
    const { payload, json } = scrubFeedbackPayload(received)
    const feedback = (payload as Json).contexts.feedback
    assert.equal(feedback.contact_email, 'jane@example.com')
    assert.equal(feedback.name, 'Jane')
    assert.equal(feedback.associated_event_id, '4111111111111111')
    assert.equal(feedback.replay_id, 'abcdef0123456789')
    assert.equal(feedback.source, 'widget')
    assert.notInclude(feedback.message, 'bob@example.com')
    assert.equal((payload as Json).extra.password, F)
    assert.deepEqual(JSON.parse(json), payload)
    // `received` is not changed.
    assert.equal(received.contexts.feedback.contact_email, 'jane@example.com')
    assert.equal(received.extra.password, 'secret')
  })
})

describe('scrubEventPayload: node budget', () => {
  test('beyond the node budget, the remaining nodes are dropped and the truncation is marked', () => {
    const MIB = 1024 * 1024
    const numbers = scrubEventPayload({ extra: { values: new Array(520_000).fill(1) } })
    assert.isAtMost(Buffer.byteLength(numbers.json), MIB)
    const values = (numbers.payload.extra as { values: unknown[] }).values
    assert.equal(values.at(-1), TRUNCATED)
    assert.equal(values.filter((value) => value === TRUNCATED).length, 1)
    assert.notInclude(values, F)
    assert.isFalse(values.includes(null))

    const wide: Record<string, number> = {}
    for (let i = 0; i < 200_000; i++) wide[`k${i}`] = 1
    const keys = scrubEventPayload({ extra: wide })
    const entries = keys.payload.extra as Record<string, unknown>
    assert.equal(entries[TRUNCATED], TRUNCATED)
    assert.lengthOf(
      Object.keys(entries).filter((name) => name === TRUNCATED),
      1,
    )
    assert.isFalse(Object.values(entries).includes(null))
    assert.notInclude(Object.values(entries), F)
    assert.isBelow(Buffer.byteLength(keys.json), Buffer.byteLength(JSON.stringify(wide)) + 1024)
  })

  test('never keeps a sensitive value beyond the budget', () => {
    const filler = new Array(MAX_SCRUB_NODES + 10).fill(1)
    const { json } = scrubEventPayload({
      extra: {
        filler,
        password: 'hunter2',
        owner: 'jean.dupont@example.com',
        tail: [{ token: 'hunter2', mail: 'jean.dupont@example.com' }, 'jean.dupont@example.com'],
        raw: JSON.stringify({ secret: 'hunter2', mail: 'jean.dupont@example.com' }),
      },
    })
    assert.notInclude(json, 'hunter2')
    assert.notInclude(json, 'jean.dupont@example.com')
    assert.include(json, TRUNCATED)
  })
})
