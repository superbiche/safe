'use strict'
// node -e <this> -- <npm's directory> <key> [options of npm]
// Prints one registry of npm's configuration as JSON, without its user, its
// password, its query and its fragment. npm's own loader reads the files.
const [npmPath, key, ...options] = process.argv.slice(1)
const load = (name) => require(require('path').join(npmPath, 'node_modules', name))
const Config = load('@npmcli/config')
const { definitions, flatten, shorthands } = load('@npmcli/config/lib/definitions')
const config = new Config({
  npmPath, definitions, flatten, shorthands,
  argv: [process.execPath, 'npm', ...options], cwd: process.cwd(), env: process.env,
})
config.load().then(() => {
  const value = config.get(key)
  if (value == null || value === '') return process.stdout.write('""')
  const url = new URL(value)
  process.stdout.write(JSON.stringify(url.origin + url.pathname))
}).catch(() => process.exit(3))
