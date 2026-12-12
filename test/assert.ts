import { strict } from 'node:assert'

type Text = string | readonly unknown[]

type Assert = {
  equal(actual: unknown, expected: unknown, message?: string): void
  deepEqual(actual: unknown, expected: unknown, message?: string): void
  isTrue(value: unknown): void
  isFalse(value: unknown): void
  isUndefined(value: unknown): void
  isString(value: unknown): void
  lengthOf(value: { length: number }, length: number): void
  isBelow(value: number, limit: number, message?: string): void
  isAtMost(value: number, limit: number): void
  include(text: Text, part: unknown): void
  notInclude(text: Text, part: unknown): void
}

const includes = (text: Text, part: unknown) => (text as readonly unknown[]).includes(part)

/** `node:assert` with the few named checks of the tests. */
export const assert: Assert = {
  equal: (actual, expected, message) => strict.equal(actual, expected, message),
  deepEqual: (actual, expected, message) => strict.deepEqual(actual, expected, message),
  isTrue: (value) => strict.equal(value, true),
  isFalse: (value) => strict.equal(value, false),
  isUndefined: (value) => strict.equal(value, undefined),
  isString: (value) => strict.equal(typeof value, 'string'),
  lengthOf: (value, length) => strict.equal(value.length, length),
  isBelow: (value, limit, message) =>
    strict.ok(value < limit, message ?? `${value} is not below ${limit}`),
  isAtMost: (value, limit) => strict.ok(value <= limit, `${value} is more than ${limit}`),
  include: (text, part) => strict.ok(includes(text, part), `${String(part)} is missing`),
  notInclude: (text, part) => strict.ok(!includes(text, part), `${String(part)} is present`),
}
