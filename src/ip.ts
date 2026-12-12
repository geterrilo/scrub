/**
 * Truncation of `user.ip_address`, to keep less data: IPv4 to /24 (last byte `0`), IPv6 to /48
 * (first 3 groups, canonical compressed form). Any other value is filtered. Pure logic, no I/O.
 */
import { FILTERED } from './patterns.ts'

/** Longest IP text examined (IPv6 with an embedded IPv4 and a zone included); beyond: filtered. */
const MAX_IP_LENGTH = 64

/** The 4 bytes of an IPv4 address, `null` if it is not one (`01.2.3.4` is not). */
function parseIpv4(address: string): number[] | null {
  const octets = address.split('.')
  if (octets.length !== 4) return null
  if (!octets.every((octet) => /^(?:0|[1-9][0-9]{0,2})$/.test(octet) && Number(octet) <= 255)) {
    return null
  }
  return octets.map(Number)
}

/** 16-bit groups of one side of `::`, `null` if one is invalid. */
function parseGroups(side: string): number[] | null {
  if (side === '') return []
  const groups = side.split(':')
  if (!groups.every((group) => /^[0-9A-Fa-f]{1,4}$/.test(group))) return null
  return groups.map((group) => Number.parseInt(group, 16))
}

/** The 8 groups of an IPv6 address, `::` and embedded IPv4 expanded; `null` if it is not one. */
function parseIpv6(address: string): number[] | null {
  let text = address
  if (text.includes('.')) {
    const lastColon = text.lastIndexOf(':')
    const octets = lastColon === -1 ? null : parseIpv4(text.slice(lastColon + 1))
    if (octets === null) return null
    const [a, b, c, d] = octets as [number, number, number, number]
    const high = ((a << 8) | b).toString(16)
    const low = ((c << 8) | d).toString(16)
    text = `${text.slice(0, lastColon + 1)}${high}:${low}`
  }
  const sides = text.split('::')
  if (sides.length > 2) return null
  const before = parseGroups(sides[0] as string)
  if (before === null) return null
  if (sides.length === 1) return before.length === 8 ? before : null
  const after = parseGroups(sides[1] as string)
  if (after === null || before.length + after.length > 7) return null
  return [...before, ...new Array<number>(8 - before.length - after.length).fill(0), ...after]
}

/**
 * First 48 bits of an IPv6 address in canonical form (RFC 5952). The last 5 groups are zeros, so
 * `::` always replaces the end, with the zeros that come just before.
 */
function formatIpv6Prefix(groups: number[]): string {
  const kept = groups.slice(0, 3)
  while (kept.at(-1) === 0) kept.pop()
  return `${kept.map((group) => group.toString(16)).join(':')}::`
}

/**
 * Truncated IP address: IPv4 as `a.b.c.0`, IPv6 on its first 48 bits (`2001:db8:85a3::`), mapped
 * IPv4 (`::ffff:a.b.c.d`) like an IPv4. A value that is not a valid IP address (`{{auto}}`, empty
 * string, number, object...) gives `[Filtered]`.
 */
export function truncateIp(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_IP_LENGTH) {
    return FILTERED
  }
  const octets = parseIpv4(value)
  if (octets !== null) return `${octets.slice(0, 3).join('.')}.0`
  const zone = value.indexOf('%')
  const groups = parseIpv6(zone === -1 ? value : value.slice(0, zone))
  if (groups === null) return FILTERED
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    const [high, low] = [groups[6] as number, groups[7] as number]
    return `${high >> 8}.${high & 0xff}.${low >> 8}.0`
  }
  return formatIpv6Prefix(groups)
}
