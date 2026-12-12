import { FILTERED } from './markers.ts'

/** Part of a text to filter: `to` is excluded. */
export type Range = [from: number, to: number]

/** Filters every range, in any order; those that overlap give a single `[Filtered]`. */
export function filterRanges(text: string, ranges: Range[]): string {
  if (ranges.length === 0) return text
  ranges.sort((a, b) => a[0] - b[0])
  let out = ''
  let copied = 0
  let filteredTo = -1
  for (const [from, to] of ranges) {
    if (from >= filteredTo) {
      out += text.slice(copied, from) + FILTERED
      filteredTo = to
    } else if (to > filteredTo) {
      filteredTo = to
    }
    copied = filteredTo
  }
  return out + text.slice(copied)
}

/**
 * The text with these ranges hidden, at the same positions: the next rule does not read them
 * again. `*` is not a digit, a letter nor a separator of any rule. The ranges are in order and do not
 * overlap, as each rule finds them.
 */
export function hideRanges(text: string, ranges: readonly Range[]): string {
  if (ranges.length === 0) return text
  let out = ''
  let copied = 0
  for (const [from, to] of ranges) {
    out += text.slice(copied, from) + '*'.repeat(to - from)
    copied = to
  }
  return out + text.slice(copied)
}
