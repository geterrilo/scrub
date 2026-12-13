# @errilo/scrub

Remove secrets and personal data from Sentry-compatible error events.

These are the rules [Errilo](https://www.errilo.com/en/), an error tracker compatible with Sentry SDKs, runs on every event before it stores anything. They are published so that you can read what is filtered, and run them yourself. No dependency, no I/O, no network: it runs in Node.js, in a browser and in a Web Worker.

Try them in your browser: paste an event or some logs in the [PII scrubber](https://www.errilo.com/en/tools/pii-scrubber/), and see which rule masks what. Nothing is uploaded.

```sh
npm install @errilo/scrub
```

```js
import { scrubEventPayload } from '@errilo/scrub'

const { payload, json } = scrubEventPayload({
  message: 'Payment failed for jane@example.com',
  request: { url: 'https://shop.example/pay?token=abc&step=2' },
  extra: { password: 'hunter2', attempts: 3 },
})
// payload.message      Payment failed for [Filtered]
// payload.request.url  https://shop.example/pay?token=[Filtered]&step=2
// payload.extra        { password: '[Filtered]', attempts: 3 }
```

The input is never changed. If the scrubbing of an event ever failed, the result would be `{ "message": "[Filtered]" }`: nothing unscrubbed goes through.

## What is filtered

**The whole value of a sensitive name**, at any depth, whatever the case: a name that holds `token`, `secret`, `password`, `apikey`, `authorization`, `cookie`, `session`, `csrf`, `credential`, `privatekey`, `creditcard`, `email`..., or the word `auth`, `pass`, `pwd`, `pin`, `otp`, `sid`, `jwt`, `bearer`, `cvv`... The lists are at the top of [`src/patterns.ts`](src/patterns.ts). This covers object keys, `[name, value]` pairs, `{ name, value }` objects, headers, query strings and form bodies.

**In any free text** (messages, breadcrumbs, tags, extra data, local variables, headers...), the match is replaced and the rest is kept:

- email addresses, IPv4 and IPv6 addresses, card numbers (13 to 19 digits that pass Luhn), IBANs (length of the country and check key);
- secrets with a known format: tokens of Stripe, GitHub, GitLab, AWS, Google, Slack, npm, OpenAI, Anthropic, SendGrid, Sentry and Errilo, JWTs, `Bearer` tokens, PEM private keys, Laravel application keys. The list is in [`src/secrets.ts`](src/secrets.ts);
- the value of a sensitive name: `password=x`, `token: x`, `"secret": "x"`, `Authorization: Bearer x`, `<password>x</password>`, also URL-encoded or in JSON serialized in a string;
- in URLs of any scheme: the credentials (`postgres://user:pass@db`) and the sensitive parameters.

## What is kept

- **Fields that grouping, source maps or display need**: at the root `event_id`, `timestamp`, `platform`, `level`, `release`, `dist`, `environment`, `sdk`, `modules`, `fingerprint`, `debug_meta`...; in stack frames the function, the module, the position and the lines of source code; the type of an exception. A sensitive name is still filtered there.
- **`user.ip_address`**, by default. With `{ truncateIp: true }`, only the network stays: `203.0.113.9` gives `203.0.113.0`, `2001:db8:85a3::8a2e:370:7334` gives `2001:db8:85a3::`.
- **The contact details of a user feedback** (`scrubFeedbackPayload`): the name and the email address people typed to be contacted back.

## What it does not catch

No rule set finds everything. Filter these at the source, in the `beforeSend` of your SDK:

- names, phone numbers, postal addresses, social security numbers;
- a secret without a telling name nor a known format: a password alone in a sentence, a token in the path of a URL (`/reset/abc`), the signature of a URL (`X-Amz-Signature`);
- what you put in `environment`, `release` or the other fields that are kept;
- a secret written in the source code lines, function names or file names of a stack trace;
- obfuscated email addresses;
- digits inside a UUID: in free text, a well-formed UUID (version 1 to 8) is never read as a card number, unless a letter, a digit or a hyphen is glued to it. Under a sensitive name, it is filtered like any other value;
- a card number used as a `user.id`, without spaces or hyphens: a `user.id` made of digits only is kept, because nothing tells a long numeric id from a card number. With a separator, it is filtered.

It can also filter too much: a version number like `1.2.3.4` in free text, a numeric identifier that happens to pass Luhn (except in `user.id`), a name like `secretary`.

## API

| Export                                     | Role                                                                    |
| ------------------------------------------ | ----------------------------------------------------------------------- |
| `scrubEventPayload(event, options?)`       | Scrubs an event. Returns `{ payload, json }`, never throws              |
| `scrubFeedbackPayload(feedback, options?)` | Same for a user feedback item                                           |
| `scrubString(text)`                        | Scrubs a free text                                                      |
| `isSensitiveKey(name)`                     | Whether the value of this name is filtered                              |
| `truncateIp(value)`                        | Network of an IP address, `[Filtered]` if it is not one                 |
| `FILTERED`, `TRUNCATED`                    | The markers: `[Filtered]`, and `[Truncated]` where a huge event was cut |

An event is scrubbed up to 64 levels deep and 100,000 values. Deeper, the value is filtered; beyond, the rest is dropped.

## License

[MIT](LICENSE)
