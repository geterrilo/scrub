/**
 * Runs the built package on the Node.js that runs this file: the CI uses the oldest one `engines`
 * promises. Plain JavaScript, that version does not run TypeScript.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { scrubEventPayload, scrubString, truncateIp } from '@errilo/scrub'

const { engines } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
const oldest = engines.node.replace('>=', '')
assert.equal(process.versions.node.split('.')[0], oldest, 'not the oldest supported Node.js')

const { json } = scrubEventPayload({
  message: 'hi jane@example.com, 10.0.0.1',
  extra: { token: 'x', body: '{"password":"x"}' },
})
assert.equal(
  json,
  '{"message":"hi [Filtered], [Filtered]","extra":{"token":"[Filtered]","body":"{\\"password\\":\\"[Filtered]\\"}"}}',
)
assert.equal(scrubString('%0ABearer a1B2c3D4e5F6g7H8i9J0'), '%0ABearer [Filtered]')
assert.equal(truncateIp('2001:db8:85a3::1'), '2001:db8:85a3::')
console.log(`OK on Node.js ${process.versions.node}`)
