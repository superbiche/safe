'use strict'
const fs = require('fs')
const path = require('path')
const npmDir = process.argv[2]
const mode = process.argv[3]
const input = JSON.parse(fs.readFileSync(['config-stage', 'npm-run'].includes(mode) ? process.argv[4] : 0, 'utf8'))
const mod = (m) => require(path.join(npmDir, 'node_modules', m))
const out = (o) => process.stdout.write(JSON.stringify(o))
const registryConfig = (flat) => {
  const strip = (raw) => {
    if (typeof raw !== 'string' || !raw.trim()) return ''
    try {
      const url = new URL(raw)
      if (url.search || url.hash) return 'invalid://query-or-fragment'
      url.username = ''
      url.password = ''
      return url.href
    } catch {
      return 'invalid://unparseable'
    }
  }
  const scoped = Object.fromEntries(Object.entries(flat)
    .filter(([key, value]) => /^@[^/]+:registry$/.test(key) && typeof value === 'string' && value.trim())
    .map(([key, value]) => [key, strip(value)]))
  return { schema_version: 1, registry: strip(flat.registry), scope: typeof flat.scope === 'string' ? flat.scope : '', scoped }
}

// Whether a registry's own URL carries a name or a password: npm's cache keeps
// the URL of every request as the name of its entry.
const credentialsInURL = (flat) => Object.entries(flat).some(([key, value]) => {
  if (key !== 'registry' && !/^@[^/]+:registry$/.test(key)) return false
  try {
    const url = new URL(value)
    return url.username !== '' || url.password !== ''
  } catch {
    return false
  }
})

// Filter exact carried values before npm output reaches scratch or stderr.
// Keep enough of the stream pending to catch a token split between writes.
const runNpm = async () => {
  const { spawn } = require('node:child_process')
  const { once } = require('node:events')
  const { Transform } = require('node:stream')
  const { pipeline } = require('node:stream/promises')
  const secrets = input.names.map((name) => process.env[name]).filter(Boolean)
  const overlap = Math.max(0, ...secrets.map((value) => Buffer.byteLength(value) - 1))
  const needles = secrets.map((secret) => Buffer.from(secret))
  const filter = () => {
    let pending = Buffer.alloc(0)
    const drain = (stream, end) => {
      let boundary = end ? pending.length : pending.length - overlap
      while (boundary > 0) {
        let start = boundary
        let size = 0
        for (const needle of needles) {
          const index = pending.indexOf(needle)
          if (index >= 0 && (index < start || index === start && size && needle.length > size)) {
            start = index
            size = needle.length
          }
        }
        stream.push(pending.subarray(0, start))
        if (size) stream.push('[redacted]')
        pending = pending.subarray(start + size)
        boundary -= start + size
      }
    }
    return new Transform({
      transform(chunk, encoding, done) {
        pending = Buffer.concat([pending, chunk])
        drain(this, false)
        done()
      },
      flush(done) {
        drain(this, true)
        done()
      },
    })
  }
  const [command, ...argv] = process.argv.slice(5)
  const child = spawn(command, argv, { stdio: ['ignore', 'pipe', 'pipe'] })
  const [[code, signal]] = await Promise.all([
    once(child, 'close'),
    pipeline(child.stdout, filter(), process.stdout, { end: false }),
    pipeline(child.stderr, filter(), process.stderr, { end: false }),
  ])
  if (signal) process.kill(process.pid, signal)
  process.exitCode = code ?? 125
}

const REGISTRY = new Set(['version', 'range', 'tag'])
if (mode === 'npm-run') {
  runNpm().catch(() => { process.exitCode = 125 })
} else if (mode === 'capability') {
  const version = JSON.parse(fs.readFileSync(path.join(npmDir, 'package.json'), 'utf8')).version
  const semver = mod('semver')
  // a version that is not a semantic version says nothing about the npm: a failed probe
  if (typeof version !== 'string' || semver.valid(version) === null) process.exit(3)
  const atFloor = semver.gte(version, input.floor)
  // a definitions module that does not load (or has no definitions) is a probe that FAILED, never
  // "the options are missing": the answer then says nothing about the npm
  let defs = null
  try { defs = mod('@npmcli/config/lib/definitions').definitions } catch (e) { process.exit(3) }
  if (!defs || typeof defs !== 'object' || Array.isArray(defs)) process.exit(3)
  const missing = input.options.filter((k) => !Object.prototype.hasOwnProperty.call(defs, k))
  // options the lane passes only where the npm defines them (not required: an npm without them is still served)
  const defined = (Array.isArray(input.optional) ? input.optional : []).filter((k) => Object.prototype.hasOwnProperty.call(defs, k))
  out({ version, atFloor, missing, defined })
} else if (mode === 'selection') {
  const env = mod('npm-install-checks/lib/current-env.js')
  const cfg = input.config
  const given = (k) => (typeof cfg[k] === 'string' && cfg[k] !== '' ? cfg[k] : null)
  const os = given('os') || env.os()
  const cpu = given('cpu') || env.cpu()
  const libc = given('libc') || env.libc(os)
  const include = Array.isArray(cfg.include) ? cfg.include : []
  const omit = (Array.isArray(cfg.omit) ? cfg.omit : []).filter((x) => !include.includes(x))
  out({ os, cpu, libc: libc === undefined ? null : libc, omit })
} else if (mode === 'agreement') {
  const npa = mod('npm-package-arg')
  const validate = mod('validate-npm-package-name')
  const disagreements = []
  for (const c of input.checked) {
    let ok = false
    try {
      if (c.kind === 'name') {
        ok = !!validate(c.name).validForOldPackages
      } else if (c.kind === 'arg') {
        const r = npa(c.spec, '/')
        ok = r.registry === true && !!r.name && r.type === 'version'
      } else if (c.kind === 'dep' || c.kind === 'override-value') {
        const r = npa.resolve(c.name, c.spec, '/')
        ok = r.registry === true && REGISTRY.has(r.type)
      } else if (c.kind === 'override-key') {
        const r = npa(c.spec, '/')
        ok = r.registry === true && !!r.name && REGISTRY.has(r.type)
      } else if (c.kind === 'alias') {
        // an alias dependency exactly as the lockfile spells it: an alias for that same registry package
        const r = npa.resolve('alias', c.spec, '/')
        ok = r.type === 'alias' && !!r.subSpec && r.subSpec.registry === true && r.subSpec.name === c.name && REGISTRY.has(r.subSpec.type)
      }
    } catch (e) {
      ok = false
    }
    if (!ok) disagreements.push({ kind: c.kind, name: c.name, spec: c.spec })
  }
  out({ disagreements })
} else if (mode === 'deref') {
  // npm's own command resolution (exact name, alias, unique abbreviation, camelCase), offline
  const { deref } = require(path.join(npmDir, 'lib', 'utils', 'cmd-list.js'))
  if (typeof input.token !== 'string') process.exit(3)
  const r = deref(input.token)
  out({ command: typeof r === 'string' ? r : null })
} else if (mode === 'workspaces') {
  // npm's own @npmcli/map-workspaces over the verified snapshot: a module that
  // does not load or an answer of another shape is a failed probe, never "no members".
  let mapWorkspaces = null
  try { mapWorkspaces = mod('@npmcli/map-workspaces') } catch (e) { process.exit(3) }
  if (typeof mapWorkspaces !== 'function') process.exit(3)
  if (typeof input.cwd !== 'string' || !input.cwd || !input.pkg || typeof input.pkg !== 'object' || Array.isArray(input.pkg)) process.exit(3)
  let rootReal = ''
  try { rootReal = fs.realpathSync(input.cwd) } catch (e) { process.exit(3) }
  Promise.resolve(mapWorkspaces({ cwd: input.cwd, pkg: input.pkg })).then((ws) => {
    if (!(ws instanceof Map)) process.exit(3)
    const members = []
    for (const [name, dir] of ws.entries()) {
      if (typeof name !== 'string' || !name || typeof dir !== 'string' || !dir) process.exit(3)
      const rel = path.relative(rootReal, fs.realpathSync(dir)).split(path.sep).join('/')
      if (!rel || rel === '.' || rel === '..' || rel.startsWith('../') || path.isAbsolute(rel)) process.exit(3)
      members.push({ name, path: rel })
    }
    members.sort((a, b) => a.path.localeCompare(b.path))
    out({ members })
  }).catch((e) => {
    const code = e && typeof e.code === 'string' ? e.code : ''
    if (code === 'EDUPLICATEWORKSPACE' || code === 'EWORKSPACESCONFIG' || code === 'EJSONPARSE') {
      out({ error_code: code })
      process.exit(4)
    }
    process.exit(3)
  })
} else if (['config-discover', 'config-audit', 'config-stage'].includes(mode)) {
  const Config = mod('@npmcli/config')
  const { definitions, flatten, nerfDarts, shorthands } = mod('@npmcli/config/lib/definitions')
  const expand = mod('@npmcli/config/lib/env-replace.js')
  const { isDeepStrictEqual: equal } = require('node:util')
  const runtimeEnv = { ...process.env }
  const layers = ['builtin', 'global', 'user', 'project', 'env', 'cli']
  const expandLayers = layers.slice(1)
  // What a diagnostic may print of a key or a variable name. A registry key
  // (//host/path/:setting) is reduced to its host and its setting: a path or a
  // user part can hold a secret. Used for every label the probe emits.
  const safeLabel = (label) => {
    if (typeof label !== 'string' || !label || /[\s\x00-\x1f\x7f\\]/.test(label)) return '(unprintable)'
    if (label.startsWith('//')) {
      const idx = label.lastIndexOf('/:')
      if (idx < 2) return '(unprintable)'
      const prefix = label.slice(0, idx + 1)
      const setting = label.slice(idx + 2)
      if (!/^[A-Za-z0-9_.-]+$/.test(setting)) return '(unprintable)'
      try {
        const u = new URL('https:' + prefix)
        if (!u.host || !/^[A-Za-z0-9._:\[\]-]+$/.test(u.host)) return '(unprintable)'
        const hasPath = u.pathname !== '/' || u.search !== '' || u.hash !== ''
        return `//${u.host}${hasPath ? '/.../' : '/'}:${setting}`
      } catch {
        return '(unprintable)'
      }
    }
    // No slash outside a registry key: a key written with a scheme
    // (https://host/<secret>/:_authToken) would carry its path into a label.
    return /^[A-Za-z0-9_@.:-]+$/.test(label) ? label : '(unprintable)'
  }
  const active = (value) => value != null && value !== '' && value !== false
  const getKeys = (cfg) => new Set([...cfg.data.values()].flatMap(({ data }) => Object.keys(data)))
  const load = async (cwd, argv, pwd) => {
    process.chdir(cwd)
    const env = Object.assign(Object.create(null), runtimeEnv)
    if (pwd !== undefined) env.PWD = pwd
    const cfg = new Config({
      npmPath: npmDir, definitions, flatten, nerfDarts, shorthands,
      argv: [process.execPath, path.join(npmDir, 'bin/npm-cli.js'), ...argv], env, warn: false,
    })
    await cfg.load()
    return cfg
  }
  // Inspect npm's own raw layer entries (after INI parsing, nopt and env-key
  // normalization). Npm reads env[name] even for escaped references. Change
  // one candidate at a time and require the parsed key or value to change.
  const references = (cfg, rawKey, rawValue) => {
    const env = cfg.env
    const seen = new Set()
    const parse = () => {
      const key = expand(rawKey, cfg.env)
      return [key, cfg.parseField(rawValue, key)]
    }
    const observe = (sentinel, name) => {
      cfg.env = new Proxy(env, {
        get(target, property) {
          if (typeof property !== 'string') return Reflect.get(target, property)
          seen.add(property)
          return !name || property === name ? sentinel : target[property]
        },
      })
      return parse()
    }
    try {
      observe('safe-env-observation-a', null)
      // Both sentinels can parse to the same invalid Date. The audit
      // separately refuses any explicit before date, even in that case.
      return [...seen].filter((name) =>
        !equal(observe('safe-env-observation-a', name), observe('safe-env-observation-b', name)))
    } finally {
      cfg.env = env
    }
  }

  const rawHasKey = (cfg, layer, key) => {
    const raw = cfg.data.get(layer)?.raw
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
    return Object.keys(raw).some((rawKey) => expand(rawKey, cfg.env) === key)
  }

  const defaultGlobalFile = (cfg) => {
    // npm's default globalconfig setter absorbs assignments from other
    // layers, so find() can still report "default". Check what npm read.
    if (!['cli', 'env', 'project', 'user'].every((layer) => rawHasKey(cfg, layer, 'globalconfig') === false)) {
      return false
    }
    const slot = Object.getOwnPropertyDescriptor(cfg.data.get('default')?.data ?? {}, 'globalconfig')
    if (typeof slot?.get === 'function') return true
    // A builtin assignment belongs to the installation. A global file's
    // own assignment is diagnosed by check(), after reading that file.
    return !!slot && Object.hasOwn(slot, 'value') &&
      ['builtin', 'global'].some((layer) => rawHasKey(cfg, layer, 'globalconfig') === true)
  }

  // Only config selected by the installed npm and the lane's home may grant
  // names. An explicit npm_config_userconfig, globalconfig or prefix can
  // still be audited as an ordinary config path but cannot grant names.
  const operatorLayer = (cfg, layer) => {
    const source = cfg.find(layer + 'config')
    if (source !== 'default' && source !== 'builtin') return false
    return layer !== 'global' || (['default', 'builtin'].includes(cfg.find('prefix')) && defaultGlobalFile(cfg))
  }
  // Shells, dynamic loaders, Node, npm, transport, version managers and
  // safe can all give an environment name meaning outside npmrc expansion.
  const controlNames = new Set([
    'PWD', 'OLDPWD', 'PATH', 'HOME', 'USER', 'LOGNAME', 'TMPDIR', 'TMP', 'TEMP',
    'SHELL', 'IFS', 'ENV', 'SHELLOPTS', 'CDPATH', 'GLOBIGNORE', 'FUNCNEST',
    'EXECIGNORE', 'POSIXLY_CORRECT', 'SHLVL', '_', 'ZDOTDIR', 'FPATH',
    'GLIBC_TUNABLES', 'GCONV_PATH', 'LIBPATH', 'SHLIB_PATH', 'NODE', 'NODEBUG',
    'INIT_CWD', 'PREFIX', 'DESTDIR', 'PROXY', 'LANG', 'LANGUAGE', 'TZ', 'TZDIR',
    'COMSPEC', 'SYSTEMROOT', 'EDITOR', 'VISUAL', 'TERM', 'NO_COLOR',
    'GODEBUG', 'GOROOT', 'CI', 'CONTINUOUS_INTEGRATION', 'CLAUDECODE', 'OPENCODE',
  ])
  const controlPrefix = /^(?:BASH|ZSH_|KSH_|LD_|DYLD_|MALLOC_|NODE_|UV_|V8_|OPENSSL_|SSL_|CURL_|GIT_|SSH_|NPM_|SAFE_|MISE_|ASDF_|COREPACK_|NVM_|VOLTA_|FNM_|NODENV_|LC_|CI_|CODEX_)/
  const control = (name) => {
    if (name === 'NPM_TOKEN' || name === 'NODE_AUTH_TOKEN') return false
    const upper = name.toUpperCase()
    return controlNames.has(upper) || controlPrefix.test(upper) || /_(?:PROXY|CI)$/.test(upper)
  }
  // Keep newly carried values in runtime credential and transport inputs.
  // Resolution and selection settings can materialize values in lockfiles,
  // bind arguments or registry admission documents.
  const runtimeSetting = /^(?:(?:\/\/[^{}]+:)?(?:_authToken|_auth|_password|auth|authToken|username|password|email|certfile|keyfile)|ca|cafile|cert|key|proxy|https-proxy|noproxy)$/
  const inspectReferences = (cfg) => {
    const names = new Set()
    for (const layer of expandLayers) {
      const entry = cfg.data.get(layer)
      if (entry.loadError && entry.loadError.code !== 'ENOENT') throw new Error('npm config load failed')
      for (const [rawKey, rawValue] of Object.entries(entry.raw || {})) {
        const key = safeLabel(rawKey)
        for (const name of references(cfg, rawKey, rawValue)) {
          const variable = safeLabel(name)
          if (layer !== 'user' && layer !== 'global') return { cause: 'untrusted_expansion', key, variable, layer }
          if (!/^[A-Za-z_][A-Za-z_0-9]*$/.test(name) || control(name)) {
            return { cause: 'control_variable', key, variable, layer }
          }
          if (!operatorLayer(cfg, layer)) return { cause: 'alternate_config', key, variable, layer }
          if (!runtimeSetting.test(rawKey)) {
            const startup = /^(?:node-options|script-shell|onload-script|extension-file|userconfig|globalconfig|cache|logs-dir|prefix)$/.test(rawKey)
            return { cause: startup ? 'startup' : 'setting_expansion', key, variable, layer }
          }
          names.add(name)
        }
      }
    }
    return { names: [...names].sort() }
  }

  const check = (cfg, phase) => {
    const get = (key) => cfg.get(key)
    const reason = (cause, key, layer = cfg.find(key)) => ({ cause, key: safeLabel(key), layer })
    for (const layer of layers) {
      const { data } = cfg.data.get(layer)
      if (['global', 'user', 'project'].includes(layer)) {
        for (const key of ['userconfig', 'globalconfig']) {
          if (input.never.includes(key) && (rawHasKey(cfg, layer, key) === true ||
              Object.hasOwn(data, key) && active(data[key]))) return reason('startup', key, layer)
        }
      }
      for (const key of Object.keys(data)) {
        if (input.never.includes(key) && active(data[key])) {
          // Storage is pinned by the lane. The shell checks explicit
          // config-file paths before npm's loader reads them.
          if (key === 'cache' || key === 'logs-dir') continue
          if (['userconfig', 'globalconfig'].includes(key) && layer !== 'builtin') continue
          return reason('startup', key, layer)
        }
        if (/^(?:\/\/.*:)?(?:certfile|keyfile)$/.test(key) && data[key] != null && data[key] !== '' &&
            (typeof data[key] !== 'string' || !path.isAbsolute(data[key]))) {
          return reason('relative_tls_file', key, layer)
        }
        if (['workspace', 'workspaces', 'include-workspace-root'].includes(key) && layer !== 'cli' &&
            (data[key] === true || Array.isArray(data[key]) && data[key].length > 0)) {
          return reason('setting', key, layer)
        }
      }
    }

    if (get('cache') !== input.cache) return reason('startup', 'cache')
    if (get('logs-dir') !== input.logs) return reason('startup', 'logs-dir')
    if (get('package-lock') !== true) return reason('setting', 'package-lock')
    for (const [key, expected] of [['ignore-scripts', true], ['audit', false], ['fund', false],
      ['git', input.git], ['allow-git', 'none'], ['replace-registry-host', 'never'], ['logs-max', 0]]) {
      if (get(key) !== expected) return reason('invariant', key)
    }
    if (input.pinNoWorkspaces && get('workspaces') !== false) return reason('invariant', 'workspaces')
    if (phase === 'frozen' && !input.lockOnly && get('package-lock-only') === true) return reason('setting', 'package-lock-only')
    if (get('global') === true || get('location') === 'global') return reason('setting', 'global')
    if (path.resolve(cfg.localPrefix) !== process.cwd()) return reason('invariant', 'prefix')
    if (get('save') === false) return reason('setting', 'save')
    if (get('dry-run') !== (phase === 'frozen-check')) return reason('setting', 'dry-run')
    if (get('install-strategy') != null && get('install-strategy') !== 'hoisted') return reason('setting', 'install-strategy')
    if (get('min-release-age') !== input.cooldownDays) return reason('setting', 'min-release-age')
    const excludes = get('min-release-age-exclude')
    if (!Array.isArray(excludes) || !equal(excludes.filter((x) => x !== '').sort(), input.cooldownExcludes)) {
      return reason('setting', 'min-release-age-exclude')
    }
    if (get('before') != null) return reason('setting', 'before')
    return null
  }

  // Flatteners read and can set Node's process environment (npm's user agent
  // and NODE_ENV, for example). Undo their writes before the next load or exec.
  const readFlat = (cfg) => {
    try {
      return cfg.flat
    } finally {
      for (const key of Object.keys(process.env)) {
        if (!Object.hasOwn(runtimeEnv, key)) delete process.env[key]
      }
      for (const [key, value] of Object.entries(runtimeEnv)) {
        if (process.env[key] !== value) process.env[key] = value
      }
    }
  }

  const compare = (left, right, ignore = []) => {
    for (const layer of ['builtin', 'user', 'global']) {
      if (left.data.get(layer).source !== right.data.get(layer).source) return layer + ' config source'
    }
    const ignored = new Set(ignore)
    for (const key of new Set([...getKeys(left), ...getKeys(right)])) {
      if (!ignored.has(key) && !equal(left.get(key), right.get(key))) return safeLabel(key)
    }
    const leftFlat = readFlat(left)
    const rightFlat = readFlat(right)
    for (const key of new Set([...Object.keys(leftFlat), ...Object.keys(rightFlat)])) {
      // npm derives this timestamp from the clock. The exact window and
      // absence of an explicit date are checked above in every phase.
      if (key !== 'before' && !ignored.has(key) && !equal(leftFlat[key], rightFlat[key])) return safeLabel(key)
    }
    return null
  }

  const read = async (cwd, argv, phase) => {
    const cfg = await load(cwd, argv)
    const observed = inspectReferences(cfg)
    if (observed.cause) return { issue: observed }
    if (observed.names.some((name) => !input.names.includes(name))) {
      return { issue: { cause: 'changed_config', key: 'userconfig' } }
    }
    const issue = check(cfg, phase)
    if (issue) return { issue }
    // A shell launcher can synthesize PWD. Check both readings using the
    // real cwd for path resolution in every phase, including staging.
    const withPWD = await load(cwd, argv, process.cwd())
    const key = compare(cfg, withPWD)
    return key ? { issue: { cause: 'parity', key } } : { cfg }
  }


  // Keep the file identity from the decision without retaining the file
  // contents or a hash of any secret. Staging rereads the configuration and
  // refuses a user/global/builtin file that was replaced or edited meanwhile.
  const configFiles = (cfg) => Object.fromEntries(['builtin', 'user', 'global'].map((layer) => {
    const { source, loadError } = cfg.data.get(layer)
    try {
      const file = fs.statSync(source, { bigint: true })
      if (loadError || !file.isFile()) throw new Error('npm config file is not stable')
      const identity = [file.dev, file.ino, file.ctimeNs, file.size].map(String)
      return [layer, identity]
    } catch (error) {
      if (error.code === 'ENOENT' && loadError?.code === 'ENOENT') return [layer, null]
      throw error
    }
  }))

  // The binder entered staging through a held directory descriptor. Keep
  // that identity while visiting the frozen copy. A replacement of staging's
  // pathname must never redirect npm, and no new descriptor reaches npm.
  const stageFD = mode === 'config-stage' ? fs.openSync('.', fs.constants.O_DIRECTORY) : null
  const start = stageFD === null ? process.cwd() : `/proc/self/fd/${stageFD}`
  ;(async () => {
    if (mode === 'config-discover') {
      const cfg = await load(start, input.argv)
      // What npm would do without the lane's own words about ages.
      const own = (key) => ['env', 'project', 'user', 'global', 'builtin', 'default']
        .map((layer) => cfg.data.get(layer)?.data).find((data) => data && Object.hasOwn(data, key))?.[key]
      out({ ...inspectReferences(cfg), age: own('min-release-age') ?? 0, ageExcludes: [].concat(own('min-release-age-exclude') ?? []).filter((x) => x !== '') })
      return
    }
    if (stageFD !== null) {
      try {
        const frozen = await read(input.frozen, input.frozenArgv, 'frozen')
        const stage = await read(start, input.frozenArgv, 'frozen')
        const expected = JSON.parse(fs.readFileSync(input.audit, 'utf8')).files
        const key = frozen.issue?.key || stage.issue?.key || compare(frozen.cfg, stage.cfg)
        if (key || !equal(configFiles(stage.cfg), expected)) {
          process.stderr.write(`safe: npm staging configuration differs from the checked configuration (${key || 'user/global config file'})\n`)
          process.exitCode = 100
          return
        }
      } finally {
        fs.closeSync(stageFD)
      }
      await runNpm()
      return
    }
    const frozen = await read(input.frozen, input.frozenArgv, 'frozen')
    const snap = await read(input.snap, input.projectionArgv, 'projection')
    const proj = await read(input.proj, input.projectionArgv, 'projection')
    const [ci, ...frozenOptions] = input.frozenArgv
    const frozenCheck = await read(input.frozen,
      [ci, '--dry-run', '--heading=npm', '--no-color', '--loglevel=error', ...frozenOptions], 'frozen-check')
    const issue = snap.issue || proj.issue || frozen.issue || frozenCheck.issue
    if (issue) return out(issue)
    // The check's own display flags (--no-color, --loglevel=error) also move the settings npm derives from them
    // (logColor from color, silent from loglevel): a caller whose configuration says color=always or loglevel=silent
    // reads them differently from the check, and that difference is the lane's own, as the flags are.
    const checkDifference = compare(frozen.cfg, frozenCheck.cfg, ['dry-run', 'dryRun', 'heading', 'color', 'logColor', 'loglevel', 'silent'])
    if (checkDifference) return out({ cause: 'frozen_parity', key: checkDifference })
    const projectionDifference = compare(snap.cfg, proj.cfg)
    if (projectionDifference) return out({ cause: 'projection_parity', key: projectionDifference })
    // Only the lane's deliberate command-line differences may vary.
    const ignore = ['package-lock-only', 'dry-run', 'save', 'save-exact', 'save-dev', 'save-prod', 'save-optional', 'save-peer',
      'packageLockOnly', 'dryRun', 'saveExact', 'saveType', 'allow-remote', 'allowRemote', 'workspace', 'workspaces', 'include-workspace-root',
      'includeWorkspaceRoot', 'userAgent', 'heading', 'color', 'logColor', 'loglevel', 'silent']
    if (proj.cfg.get('save-exact') !== frozen.cfg.get('save-exact')) ignore.push('save-prefix', 'savePrefix')
    const frozenDifference = compare(proj.cfg, frozen.cfg, ignore)
    if (frozenDifference) return out({ cause: 'frozen_parity', key: frozenDifference })
    const platform = Object.fromEntries(['os', 'cpu', 'libc', 'omit', 'include'].map((key) => [key, frozen.cfg.get(key)]))
    const files = configFiles(proj.cfg)
    if (!equal(files, configFiles(snap.cfg)) || !equal(files, configFiles(frozen.cfg)) || !equal(files, configFiles(frozenCheck.cfg))) {
      return out({ cause: 'changed_config', key: 'userconfig' })
    }
    const flat = readFlat(proj.cfg)
    out({ registries: registryConfig(flat), credentialsInURL: credentialsInURL(flat), platform, files, legacyPeers: frozen.cfg.get('legacy-peer-deps') === true })
  })().catch(() => process.exit(3))
} else {
  process.exit(2)
}
