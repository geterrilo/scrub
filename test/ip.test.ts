import { isIPv4, isIPv6 } from 'node:net'
import { describe, test } from 'node:test'
import { FILTERED, scrubEvent, truncateIp } from '../src/index.ts'
import { assert } from './assert.ts'

describe('truncateIp', () => {
  test('IPv4: last byte set to zero', () => {
    assert.equal(truncateIp('203.0.113.9'), '203.0.113.0')
    assert.equal(truncateIp('1.2.3.0'), '1.2.3.0')
  })

  test('IPv6: first 48 bits, canonical compressed form', () => {
    assert.equal(truncateIp('2001:0db8:85a3:0000:0000:8a2e:0370:7334'), '2001:db8:85a3::')
    assert.equal(truncateIp('2001:db8:85a3::8a2e:370:7334'), '2001:db8:85a3::')
    assert.equal(truncateIp('2001:DB8:85A3::1'), '2001:db8:85a3::')
    assert.equal(truncateIp('2001:db8::1'), '2001:db8::')
    assert.equal(truncateIp('1:0:3:4:5:6:7:8'), '1:0:3::')
    assert.equal(truncateIp('fe80::1%eth0'), 'fe80::')
    assert.equal(truncateIp('::1'), '::')
    assert.equal(truncateIp('::'), '::')
    assert.equal(truncateIp('64:ff9b::192.0.2.33'), '64:ff9b::')
  })

  test('mapped IPv4: handled like an IPv4', () => {
    assert.equal(truncateIp('::ffff:1.2.3.4'), '1.2.3.0')
    assert.equal(truncateIp('::FFFF:102:304'), '1.2.3.0')
  })

  test('filters any other value', () => {
    for (const value of [
      '{{auto}}',
      '999.1.1.1',
      '1.2.3',
      '01.2.3.4',
      ' 1.2.3.4',
      '1.2.3.4/24',
      '2001:db8::zz',
      '1:2:3:4:5:6:7:8:9',
      '',
      'x'.repeat(100),
      12,
      null,
      { a: 1 },
      ['1.2.3.4'],
    ]) {
      assert.equal(truncateIp(value), FILTERED, JSON.stringify(value))
    }
  })
})

describe('scrubEvent with IP truncation', () => {
  const event = () => ({
    message: 'ok',
    user: { id: '1', ip_address: '203.0.113.9' },
    extra: { ip_address: '203.0.113.9' },
  })

  test('keeps user.ip_address without the option', () => {
    const cleaned = scrubEvent(event()) as { user: { ip_address: string } }
    assert.equal(cleaned.user.ip_address, '203.0.113.9')
  })

  test('truncates user.ip_address with the option; other IPs are still filtered', () => {
    const cleaned = scrubEvent(event(), { truncateIp: true }) as {
      user: { id: string; ip_address: string }
      extra: { ip_address: string }
    }
    assert.deepEqual(cleaned.user, { id: '1', ip_address: '203.0.113.0' })
    assert.notInclude(cleaned.extra.ip_address, '203.0.113.9')

    for (const bad of ['{{auto}}', '', 7, { a: '1.2.3.4' }, ['1.2.3.4']]) {
      const out = scrubEvent({ user: { ip_address: bad } }, { truncateIp: true }) as {
        user: { ip_address: unknown }
      }
      assert.equal(out.user.ip_address, FILTERED)
    }
  })
})

describe('IP parsing', () => {
  test('accepts the same addresses as node:net, without it', () => {
    const parts = ['0', '1', '9', '25', '255', '256', '01', 'a', 'ffff', 'FFFFF', 'g', ' ', '-']
    const joints = [':', ':', ':', '::', '.', '.', '']
    // Same sequence on each run (mulberry32).
    let seed = 42
    const pick = (list: string[]) => {
      seed = (seed + 0x6d2b79f5) | 0
      let mixed = Math.imul(seed ^ (seed >>> 15), 1 | seed)
      mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed
      return list[((mixed ^ (mixed >>> 14)) >>> 0) % list.length] as string
    }
    const groups = ['0', '1', 'a0', 'ffff']
    let valid = 0
    for (let run = 0; run < 200_000; run++) {
      const wellFormed = run % 2 === 0
      const length = 1 + (run % 9)
      let text = pick(['', '', '::', ':'])
      for (let index = 0; index < length; index++) {
        const joint = index === length - 1 ? pick(['', '', '', ':', '::', '.1.2.3']) : null
        text += pick(wellFormed ? groups : parts)
        text += joint ?? (wellFormed ? pick([':', ':', ':', ':', ':', ':', '::']) : pick(joints))
      }
      const accepted = isIPv4(text) || isIPv6(text)
      if (accepted) valid++
      assert.equal(truncateIp(text) !== FILTERED, accepted, text)
    }
    // The comparison would prove nothing on invalid addresses only.
    assert.isBelow(10_000, valid)
  })

  test('always gives a canonical IPv6 prefix', () => {
    assert.equal(truncateIp('0:0:5:1:2:3:4:5'), '0:0:5::')
    assert.equal(truncateIp('0:0:0:1:2:3:4:5'), '::')
    assert.equal(truncateIp('1:0:0:1:2:3:4:5'), '1::')
    assert.equal(truncateIp('0:7:0:1:2:3:4:5'), '0:7::')
  })
})
