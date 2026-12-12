export { truncateIp } from './ip.ts'
export { FILTERED, TRUNCATED } from './markers.ts'
export { isSensitiveKey, scrubString } from './patterns.ts'
export {
  FEEDBACK_KEPT_FIELDS,
  MAX_SCRUB_DEPTH,
  MAX_SCRUB_NODES,
  type ScrubOptions,
  scrubEvent,
  scrubEventPayload,
  scrubFeedbackPayload,
} from './scrub.ts'
