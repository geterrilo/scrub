# AGENTS.md

Rules for any AI coding agent working on this repository, and for the people who drive them. Human contributors: read [CONTRIBUTING.md](CONTRIBUTING.md) too.

## Project

`@errilo/scrub`: the rules that remove secrets and personal data from the events Errilo receives, also used in the browser and in `errilo-cli`. Public repository, MIT.

## Hard rules

- **Never filter less.** A change that lets through a value filtered today is a regression, unless the issue asks for it by name. Every rule has a test, every fixed leak too.
- **Fails closed**: what cannot be scrubbed is filtered or dropped, never kept. `scrubEventPayload` and `scrubFeedbackPayload` never throw.
- **Input is hostile**: events come from anyone. The cost stays linear: no regular expression with quadratic backtracking, no rescan of the whole text for each match, the depth and node budgets apply to everything.
- **No dependency, no I/O and no Node.js API in `src/`**. `tsconfig.build.json` has no Node.js types, and `scripts/check-package.ts` checks the build.
- **A change of the rules changes what is stored**: it is a `fix` or a `feat`, never a `refactor`, and the README says it when it describes the rule.
- **Nothing private**: no detail of how Errilo queues, limits or stores events, no link to a private repository. Test data is made up: no real person, no real secret.
- **Everything is in English**: issues, pull requests, commits, docs and code comments.
- **Oxlint lints, Biome formats.** Biome's linter stays disabled.
- **Workflows only get `contents: read`**, except `release.yml`.
- **No AI attribution**: no `Co-Authored-By` trailer for an AI, no "Generated with..." line.

## Layout

- `src/patterns.ts`: elementary rules on a name or a text (sensitive names, emails, IPs, cards, URLs, name/value pairs).
- `src/secrets.ts`: secrets recognized by their format alone (tokens, JWTs, private keys, IBANs). Only formats that cannot be mistaken. The tests build tokens from parts: nothing in the repository may look real to a secret scanner.
- `src/ranges.ts`, `src/markers.ts`: ranges to filter in a text, `[Filtered]` and `[Truncated]`.
- `src/scrub.ts`: the walk through an event, what is exempt, the budgets.
- `src/ip.ts`: truncation of `user.ip_address`.
- `test/assert.ts`: the few assertions of the tests, on top of `node:assert`.
- `scripts/oldest-node.mjs`: runs the built package on the oldest Node.js of `engines` (CI). Plain JavaScript: that version does not run TypeScript.

## Checks before a commit

`pnpm format:check && pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm check:package`
