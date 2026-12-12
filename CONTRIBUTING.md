# Contributing

Thanks for helping. Issues and pull requests are welcome, in English or in French.

**Using an AI coding agent?** It must follow [AGENTS.md](AGENTS.md). Most agents read it on their own.

1. Fork, then create a branch from `main`.
2. `pnpm install`, make your change with its tests. Node.js 24 runs the TypeScript files as they are.
3. `pnpm format:check && pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm check:package` must pass. `pnpm format` fixes formatting.
4. Open a pull request. CI runs the same checks.

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), in English: `feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `build`, `ci` or `chore`, with `!` or a `BREAKING CHANGE:` footer for a breaking change. CI rejects any other format.

Versions follow [SemVer](https://semver.org/), starting at `0.1.0`. While in 0.x, a breaking change bumps the minor version, anything else the patch version. release-please keeps a release pull request up to date from the commit messages; the maintainer merges it to publish to npm with provenance. Do not edit the version or `CHANGELOG.md` by hand.
