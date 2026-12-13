/**
 * Scrubbing of the sensitive fields of an event. Pure logic, no I/O. The elementary rules (key
 * names, email addresses, IP addresses, card numbers, query strings, URLs) are in `patterns.ts`.
 *
 * Fails closed: **every** string of the event is scanned, except an explicit list of structural
 * paths (see `childZone`) that grouping, symbolication or display depend on (`release`,
 * `filename`, `function`, `user.ip_address`...). A sensitive key name, or the name of an email
 * field, filters the whole value at any depth, in these exempt paths too. A `user.id` made of
 * digits only is kept (see `isNumericUserId`); any other `user.id` is scanned.
 *
 * The walk is iterative (explicit stack) and bounded. Beyond `MAX_SCRUB_DEPTH`, the subtree becomes
 * `[Filtered]` (constant size). Beyond `MAX_SCRUB_NODES`, the remaining nodes are dropped, never
 * copied nor replaced one by one, and a single `[Truncated]` marks each truncated container: the
 * output is at most a constant per visited node larger than the input. A dropped node never
 * reaches the output, so never as a value that was not scrubbed.
 */
import { truncateIp } from './ip.ts'
import { FILTERED, TRUNCATED } from './markers.ts'
import {
  isCardNumber,
  isSensitiveKey,
  scrubEncodedValue,
  scrubQueryString,
  scrubString,
  scrubText,
  scrubUrlsOnly,
} from './patterns.ts'

/** Maximum nesting depth that is scrubbed. */
export const MAX_SCRUB_DEPTH = 64

/** Maximum number of nodes (values) visited. */
export const MAX_SCRUB_NODES = 100_000

/** Where we are in the event: decides if strings are scanned, and what is exempt. */
type Zone =
  | 'root'
  | 'normal'
  | 'exempt'
  | 'exemptUrl'
  | 'user'
  | 'ip'
  | 'request'
  | 'requestData'
  | 'query'
  | 'queryValue'
  | 'exception'
  | 'threads'
  | 'stacktrace'
  | 'frame'

/** Root keys never scanned (Sentry protocol: identity, version, grouping). */
const EXEMPT_ROOT_KEYS = new Set([
  'event_id',
  'timestamp',
  'start_timestamp',
  'received',
  'platform',
  'level',
  'release',
  'dist',
  'environment',
  'sdk',
  'modules',
  'fingerprint',
  'type',
  'version',
  'debug_meta',
])

/** Fields of a frame never scanned (grouping, symbolication, source context). */
const EXEMPT_FRAME_KEYS = new Set([
  'function',
  'raw_function',
  'module',
  'package',
  'symbol',
  'instruction_addr',
  'context_line',
  'pre_context',
  'post_context',
  'lineno',
  'colno',
  'in_app',
  'platform',
])

/** Zone of a child, from the zone of its parent and its key. Arrays keep the zone of the parent. */
function childZone(zone: Zone, key: string, truncateIps: boolean): Zone {
  switch (zone) {
    case 'root':
      if (EXEMPT_ROOT_KEYS.has(key)) return 'exempt'
      if (key === 'user' || key === 'request' || key === 'exception') return key
      if (key === 'threads' || key === 'stacktrace') return key
      return 'normal'
    case 'user':
      if (key !== 'ip_address') return 'normal'
      return truncateIps ? 'ip' : 'exempt'
    case 'query':
      return 'queryValue'
    case 'request':
      if (key === 'query_string') return 'query'
      return key === 'data' ? 'requestData' : 'normal'
    case 'exception':
      if (key === 'values') return 'exception'
      if (key === 'type' || key === 'module' || key === 'mechanism') return 'exempt'
      return key === 'stacktrace' ? 'stacktrace' : 'normal'
    case 'threads':
      if (key === 'values') return 'threads'
      return key === 'stacktrace' ? 'stacktrace' : 'normal'
    case 'stacktrace':
      return key === 'frames' ? 'frame' : 'normal'
    case 'frame':
      if (key === 'filename' || key === 'abs_path') return 'exemptUrl'
      return EXEMPT_FRAME_KEYS.has(key) ? 'exempt' : 'normal'
    case 'exempt':
    case 'exemptUrl':
      return 'exempt'
    default:
      return 'normal'
  }
}

/**
 * Numeric `user.id` of the event: digits only, as a string or a JSON number. One long numeric id
 * out of ten passes Luhn, and nothing tells it from a card number without separators: it is kept.
 * Only the value itself, directly in the root `user` object (depth 1): an array, an object or JSON
 * in a string is scanned as usual.
 */
function isNumericUserId(zone: Zone, depth: number, key: string, value: unknown): boolean {
  if (zone !== 'user' || depth !== 1 || key !== 'id') return false
  return (typeof value === 'string' || typeof value === 'number') && /^[0-9]+$/.test(String(value))
}

type Container = Record<string, unknown> | unknown[]

/** Value still to scrub, and where to write the result. */
type PendingValue = {
  source: unknown
  parent: Container
  key: string | number
  depth: number
  zone: Zone
}

/**
 * Node budget shared by the main walk and the JSON serialized in strings. `changed` is set as soon
 * as a value is replaced: JSON that scrubbing does not change is kept as is, without serializing
 * the tree again.
 */
type Budget = { nodes: number; changed: boolean; truncateIp: boolean }

/** Safe assignment: a `__proto__` that comes from JSON becomes an own property. */
function assign(parent: Container, key: string | number, value: unknown): void {
  if (key === '__proto__') {
    Object.defineProperty(parent, key, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    })
  } else {
    ;(parent as Record<string | number, unknown>)[key] = value
  }
}

/**
 * String that looks like JSON (`{`, `[` or `"`): scrubbed recursively then serialized again, with
 * the same budget. Unreadable or truncated: `null`, and the string goes through the lexical filter.
 */
function scrubJsonString(text: string, zone: Zone, budget: Budget): string | null {
  const first = text.trimStart().charAt(0)
  if (first !== '{' && first !== '[' && first !== '"') return null
  const outerChanged = budget.changed
  try {
    const parsed: unknown = JSON.parse(text)
    budget.changed = false
    // JSON string of a string (encoded twice): the decoded value is scrubbed in turn.
    if (typeof parsed === 'string') {
      const cleaned = scrubLeaf(parsed, zone, budget)
      return cleaned === parsed ? text : JSON.stringify(cleaned)
    }
    if (typeof parsed !== 'object' || parsed === null) return null
    const cleaned = scrubTree(parsed, 'normal', budget)
    // Unchanged: the original string is kept (large integers, formatting).
    return budget.changed ? JSON.stringify(cleaned) : text
  } catch {
    // Unreadable, truncated or too deep for the stack: fall back on the lexical filter.
    return null
  } finally {
    budget.changed = outerChanged
  }
}

function scrubLeaf(text: string, zone: Zone, budget: Budget): string {
  switch (zone) {
    case 'exempt':
      return text
    case 'exemptUrl':
      return scrubUrlsOnly(text)
    case 'query':
      // Parameter string, or a single value (element of a pair).
      return scrubString(text.includes('=') ? scrubQueryString(text) : scrubEncodedValue(text))
    case 'queryValue':
      return scrubString(scrubEncodedValue(text))
    default: {
      const json = scrubJsonString(text, zone, budget)
      if (json !== null) return json
      // Form body of `request.data`: any text with a `=` is read as a query.
      const form =
        zone === 'requestData' && text.includes('=') ? scrubQueryString(text.trimStart()) : text
      return scrubString(form)
    }
  }
}

const isScanned = (zone: Zone) => zone !== 'exempt' && zone !== 'exemptUrl'

/**
 * Key names of an object for the copy: those of a scanned zone are scrubbed too. On a collision, a
 * stable suffix `#2`, `#3`... (one counter per name: linear cost). Each inspected key uses the node
 * budget; beyond it, the key is replaced without being examined.
 */
function outputKeys(entries: [string, unknown][], scanned: boolean, budget: Budget): string[] {
  const names = entries.map(([name]) => name)
  if (!scanned) return names
  const taken = new Set(names)
  const lastSuffix = new Map<string, number>()
  return names.map((name, index) => {
    if (!/[@:.0-9]/.test(name)) return name
    budget.nodes++
    if (budget.nodes > MAX_SCRUB_NODES) {
      budget.changed = true
      return `${FILTERED}#${index}`
    }
    const safe = scrubText(name)
    if (safe === name) return name
    budget.changed = true
    let candidate = safe
    if (taken.has(safe)) {
      let suffix = lastSuffix.get(safe) ?? 1
      do {
        suffix++
        candidate = `${safe}#${suffix}`
      } while (taken.has(candidate))
      lastSuffix.set(safe, suffix)
    }
    taken.add(candidate)
    return candidate
  })
}

/** Object `{ name | key | field: <sensitive name>, value }`: its value is filtered. */
function isLabelledSecret(record: Record<string, unknown>): boolean {
  return ['name', 'key', 'field'].some((label) => {
    const value = record[label]
    return typeof value === 'string' && isSensitiveKey(value)
  })
}

/** What was dropped from a container: the index of the first element (array) or the keys (object). */
type Dropped = { firstDroppedIndex: number } | { keys: string[] }

function dropFromContainer(
  truncated: Map<Container, Dropped>,
  container: Container,
  key: string | number,
): void {
  const dropped = truncated.get(container)
  if (Array.isArray(container)) {
    const index = key as number
    const first = dropped && 'firstDroppedIndex' in dropped ? dropped.firstDroppedIndex : index
    truncated.set(container, { firstDroppedIndex: Math.min(first, index) })
  } else if (dropped && 'keys' in dropped) {
    dropped.keys.push(key as string)
  } else {
    truncated.set(container, { keys: [key as string] })
  }
}

/**
 * Cuts each truncated container: an array is shortened to its first dropped element, an object
 * loses the dropped keys; a single `[Truncated]` marker is added in both cases.
 */
function applyTruncation(truncated: Map<Container, Dropped>): void {
  for (const [container, dropped] of truncated) {
    if ('firstDroppedIndex' in dropped) {
      const array = container as unknown[]
      array.length = dropped.firstDroppedIndex
      array.push(TRUNCATED)
    } else {
      for (const key of dropped.keys) delete (container as Record<string, unknown>)[key]
      assign(container, TRUNCATED, TRUNCATED)
    }
  }
}

/** Scrubbed copy of `value` (see the header of the module). */
function scrubTree(value: unknown, startZone: Zone, budget: Budget): unknown {
  const result: Container = {}
  const truncated = new Map<Container, Dropped>()
  const stack: PendingValue[] = [
    { source: value, parent: result, key: 'value', depth: 0, zone: startZone },
  ]

  while (stack.length > 0) {
    const { source, parent, key, depth, zone } = stack.pop() as PendingValue
    budget.nodes++
    if (budget.nodes > MAX_SCRUB_NODES) {
      // Budget spent: the node is not written. Its container is marked, and its end is cut when the
      // walk is over (the budget only grows: all the following ones are dropped too).
      budget.changed = true
      if (parent === result) assign(parent, key, TRUNCATED)
      else dropFromContainer(truncated, parent, key)
      continue
    }
    if (depth > MAX_SCRUB_DEPTH) {
      budget.changed = true
      assign(parent, key, FILTERED)
      continue
    }

    if (zone === 'ip') {
      // Truncation: any value of `user.ip_address`, whatever its type, goes through here.
      budget.changed = true
      assign(parent, key, truncateIp(source))
    } else if (typeof source === 'string') {
      const cleaned = scrubLeaf(source, zone, budget)
      if (cleaned !== source) budget.changed = true
      assign(parent, key, cleaned)
    } else if (Array.isArray(source)) {
      const copy: unknown[] = new Array(source.length).fill(null)
      assign(parent, key, copy)
      if (budget.nodes >= MAX_SCRUB_NODES) {
        // Budget spent (or just: the first element would be dropped): nothing is kept.
        if (source.length > 0) {
          budget.changed = true
          dropFromContainer(truncated, copy, 0)
        }
        continue
      }
      // Pair [name, value] with a sensitive name: the value is filtered, whatever the zone.
      const sensitivePair =
        source.length === 2 && typeof source[0] === 'string' && isSensitiveKey(source[0])
      // Pushed in reverse to process the elements in order: the node limit cuts the end.
      for (let index = source.length - 1; index >= 0; index--) {
        if (sensitivePair && index === 1) {
          budget.changed = true
          copy[1] = FILTERED
          continue
        }
        stack.push({ source: source[index], parent: copy, key: index, depth: depth + 1, zone })
      }
    } else if (typeof source === 'object' && source !== null) {
      const copy: Record<string, unknown> = {}
      assign(parent, key, copy)
      const record = source as Record<string, unknown>
      const entries = Object.entries(record)
      const outputNames = outputKeys(entries, isScanned(zone), budget)
      if (budget.nodes >= MAX_SCRUB_NODES) {
        // Budget spent (or just, or while naming the keys): no entry is kept, not even a filtered
        // value, and the replacement key names go away with them.
        if (entries.length > 0) budget.changed = true
        for (const outputName of outputNames) dropFromContainer(truncated, copy, outputName)
        continue
      }
      const labelled = isLabelledSecret(record)
      for (const outputName of outputNames) assign(copy, outputName, null)
      for (let index = entries.length - 1; index >= 0; index--) {
        const [name, child] = entries[index] as [string, unknown]
        const outputName = outputNames[index] as string
        if (isSensitiveKey(name) || (labelled && name === 'value')) {
          budget.changed = true
          assign(copy, outputName, FILTERED)
          continue
        }
        stack.push({
          source: child,
          parent: copy,
          key: outputName,
          depth: depth + 1,
          zone: isNumericUserId(zone, depth, name, child)
            ? 'exempt'
            : childZone(zone, name, budget.truncateIp),
        })
      }
    } else if (typeof source === 'number' && isScanned(zone) && isCardNumber(source)) {
      budget.changed = true
      assign(parent, key, FILTERED)
    } else {
      assign(parent, key, source)
    }
  }
  applyTruncation(truncated)
  return (result as Record<string, unknown>).value
}

/** Settings that change the scrubbing. */
export type ScrubOptions = {
  /** Truncates `user.ip_address` (IPv4 to /24, IPv6 to /48); an invalid value is filtered. */
  truncateIp?: boolean
}

/** Scrubbed copy of an event (parsed JSON object). Does not change `payload`. */
export function scrubEvent(
  payload: Record<string, unknown>,
  options: ScrubOptions = {},
): Record<string, unknown> {
  const budget = { nodes: 0, changed: false, truncateIp: options.truncateIp === true }
  return scrubTree(payload, 'root', budget) as Record<string, unknown>
}

/**
 * Scrubs an event (parsed JSON object): the scrubbed copy, and its JSON. Does not change
 * `received`, never throws. The result can be slightly larger than the input (`[Filtered]` is
 * longer than a short match).
 */
export function scrubEventPayload(
  received: Record<string, unknown>,
  options: ScrubOptions = {},
): {
  payload: Record<string, unknown>
  json: string
} {
  try {
    const payload = scrubEvent(received, options)
    return { payload, json: JSON.stringify(payload) }
  } catch {
    // Fails closed: nothing is kept of a payload that could not be scrubbed.
    const payload = { message: FILTERED }
    return { payload, json: JSON.stringify(payload) }
  }
}

/**
 * Fields of `contexts.feedback` kept as they are: `contact_email` and `name` are the content of the
 * feedback (visitors typed them to be contacted back); `associated_event_id` and `replay_id` are
 * hexadecimal identifiers that a card number filter could damage; `source` is structural.
 */
export const FEEDBACK_KEPT_FIELDS = [
  'contact_email',
  'name',
  'associated_event_id',
  'replay_id',
  'source',
] as const

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Same as `scrubEventPayload` for a `feedback` item: everything is scrubbed like an event
 * (`message`, `url`, `user`, `tags`, `request`...: an email address typed in the message is
 * filtered), except the `FEEDBACK_KEPT_FIELDS` of `contexts.feedback`, put back as they were after
 * the scrubbing. Does not change `received`. Fails closed like events: if the scrubbing fails,
 * nothing is put back.
 */
export function scrubFeedbackPayload(
  received: Record<string, unknown>,
  options: ScrubOptions = {},
): {
  payload: Record<string, unknown>
  json: string
} {
  const contexts = received.contexts
  const feedback = isRecord(contexts) ? contexts.feedback : undefined
  const kept: Record<string, string> = {}
  let input = received
  if (isRecord(contexts) && isRecord(feedback)) {
    const rest = { ...feedback }
    for (const field of FEEDBACK_KEPT_FIELDS) {
      const value = feedback[field]
      if (typeof value === 'string') {
        kept[field] = value
        delete rest[field]
      }
    }
    input = { ...received, contexts: { ...contexts, feedback: rest } }
  }
  const scrubbed = scrubEventPayload(input, options)
  const payload = scrubbed.payload
  const scrubbedContexts = payload.contexts
  if (
    Object.keys(kept).length > 0 &&
    isRecord(scrubbedContexts) &&
    isRecord(scrubbedContexts.feedback)
  ) {
    Object.assign(scrubbedContexts.feedback, kept)
    return { payload, json: JSON.stringify(payload) }
  }
  return scrubbed
}
