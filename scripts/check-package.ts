/**
 * Checks what npm would publish, after `pnpm build`:
 * - the tarball holds the build of `src/`, the README, the license and `package.json`, nothing else;
 * - the package has no dependency, and the build only imports its own files (it must run in a
 *   browser);
 * - the built package loads and scrubs an event.
 */
import { execSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

const root = join(import.meta.dirname, '..')
const problems: string[] = []

const modules = readdirSync(join(root, 'src')).map((file) => file.replace(/\.ts$/, ''))
const expected = [
  'LICENSE',
  'README.md',
  'package.json',
  ...modules.flatMap((name) => [`dist/${name}.d.ts`, `dist/${name}.js`]),
].toSorted()

// `npm` is a script on Windows: it needs a shell. The command is constant.
const output = execSync('npm pack --dry-run --json --ignore-scripts', {
  cwd: root,
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'ignore'],
})
// An array of packages up to npm 11, an object by package name from npm 12.
const [packed] = Object.values(JSON.parse(output) as Record<string, { files: { path: string }[] }>)
const files = (packed?.files ?? []).map((file) => file.path).toSorted()
for (const file of files) if (!expected.includes(file)) problems.push(`unexpected file: ${file}`)
for (const file of expected) if (!files.includes(file)) problems.push(`missing file: ${file}`)

const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as object
for (const field of ['dependencies', 'peerDependencies', 'optionalDependencies']) {
  if (field in manifest) problems.push(`package.json has ${field}`)
}

const IMPORT = /\b(?:from|import|require)\s*\(?\s*(['"])([^'"]+)\1/g
for (const file of files.filter((path) => path.startsWith('dist/'))) {
  const code = readFileSync(join(root, file), 'utf8')
  for (const [, , specifier = ''] of code.matchAll(IMPORT)) {
    if (!/^\.\/[a-z-]+\.(?:js|ts)$/.test(specifier)) problems.push(`${file} imports ${specifier}`)
  }
}

// By its own name, through `exports`. A variable: the type check must pass without `dist/`.
const name: string = '@errilo/scrub'
const built = (await import(name)) as typeof import('../src/index.ts')
const { json } = built.scrubEventPayload({ message: 'hi jane@example.com', extra: { token: 'x' } })
if (json !== '{"message":"hi [Filtered]","extra":{"token":"[Filtered]"}}') {
  problems.push(`the built package does not scrub an event: ${json}`)
}

if (problems.length > 0) {
  console.error(problems.join('\n'))
  process.exit(1)
}
console.log(`Package OK: ${files.length} files`)
