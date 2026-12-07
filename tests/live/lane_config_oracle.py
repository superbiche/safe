"""Exercise the actual lane probe with the selected npm's loader, offline."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    node, npm_dir, script, scratch = sys.argv[1:]
    original = Path(script).read_text()
    with tempfile.TemporaryDirectory(dir=scratch) as root:
        run_cases(node, npm_dir, original, Path(root))


def run_cases(node, npm_dir, original, root):
    home, snap, proj, frozen = (root / name for name in ("home", "snapshot", "projection", "frozen"))
    for directory in (home, snap, proj, frozen):
        directory.mkdir()
        (directory / "package.json").write_text('{"name":"audit-fixture","version":"1.0.0"}\n')
    user_rc = home / ".npmrc"
    probe = root / "probe.cjs"
    cache, logs = str(root / "cache"), str(root / "logs")
    argv = ["--ignore-scripts", "--no-audit", "--no-fund", "--git=/bin/false", "--allow-git=none",
            "--replace-registry-host=never", "--logs-max=0", f"--cache={cache}", f"--logs-dir={logs}",
            "--min-release-age=0", "--min-release-age-exclude="]
    doc = dict(snap=str(snap), proj=str(proj), frozen=str(frozen), cache=cache, logs=logs, names=[],
               git="/bin/false", cooldownDays=0, cooldownExcludes=[], pinNoWorkspaces=0, lockOnly=0,
               projectionArgv=["install", "--package-lock-only", *argv], frozenArgv=["ci", *argv],
               never=["node-options", "script-shell", "onload-script", "extension-file",
                      "userconfig", "globalconfig", "cache", "logs-dir"])
    auth = "//example.invalid/:_authToken"

    def run(mode, config, rc="", env=None):
        user_rc.write_text(rc)
        result = subprocess.run([node, str(probe), npm_dir, mode], input=json.dumps(config),
                                text=True, capture_output=True, timeout=15, cwd=snap,
                                env={"HOME": str(home), "PATH": "/usr/bin:/bin", **(env or {})})
        return result.returncode, json.loads(result.stdout) if result.stdout else {}

    def matches(result, cause, key):
        status, reply = result
        return status == 0 and reply.get("cause") == cause and reply.get("key") == key

    def audit(cause, key, rc="", **overrides):
        return lambda: matches(run("config-audit", doc | overrides, rc), cause, key)

    def discover(cause, key, rc="", env=None, options=()):
        return lambda: matches(run("config-discover", {"argv": ["install", *options]}, rc, env), cause, key)

    def disable(condition):
        return "if (" + condition + ")", "if (false && (" + condition + "))"

    def check(name, mutation, case):
        probe.write_text(original)
        if not case():
            sys.exit(f"{name}: production probe failed")
        old, new = mutation
        if original.count(old) != 1:
            sys.exit(f"{name}: mutation no longer identifies one check")
        try:
            probe.write_text(original.replace(old, new, 1))
            if case():
                sys.exit(f"{name}: mutation survived")
        finally:
            probe.write_text(original)
        if not case():
            sys.exit(f"{name}: restored probe failed")
        print(f"{name}: production pass, mutation fails, restored pass", flush=True)

    def project_reference():
        rc = snap / ".npmrc"
        rc.write_text("save-exact=${FIXTURE_TOKEN}\n")
        try:
            return discover("untrusted_expansion", "save-exact")()
        finally:
            rc.unlink()

    untrusted = ("if (layer !== 'user' && layer !== 'global') return { cause: 'untrusted_expansion', key, variable, layer }",
                 "if (layer !== 'user' && layer !== 'global') continue")
    alternate = home / "alternate.npmrc"
    alternate.write_text(auth + "=${FIXTURE_TOKEN}\n")
    unreadable = home / "not-a-file"
    unreadable.mkdir()
    check("unreadable layer", ("if (entry.loadError &&", "if (false && entry.loadError &&"),
          lambda: run("config-discover", {"argv": ["install"]},
                      env={"npm_config_userconfig": str(unreadable)}) == (3, {}))
    check("project expansion", untrusted, project_reference)
    check("env expansion", untrusted, discover("untrusted_expansion", "https-proxy",
                                               env={"npm_config_https_proxy": "http://u:${FIXTURE_TOKEN}@example.invalid/"}))
    check("CLI expansion", untrusted, discover("untrusted_expansion", "os", options=["--os=${FIXTURE_TOKEN}"]))
    check("invalid variable name", ("!/^[A-Za-z_][A-Za-z_0-9]*$/.test(name) || control(name)", "control(name)"),
          discover("control_variable", auth, auth + "=${NOT-POSIX}\n"))
    check("control variable", (" || control(name)", ""), discover("control_variable", auth, auth + '="\\u0024{PWD}"\n'))
    check("alternate npmrc", disable("!operatorLayer(cfg, layer)"),
          discover("alternate_config", auth, env={"npm_config_userconfig": str(alternate)}))
    for key, cause in (("os", "setting_expansion"), ("node-options", "startup")):
        check(f"runtime-only expansion {key}", disable("!runtimeSetting.test(rawKey)"),
              discover(cause, key, key + "=${FIXTURE_TOKEN}\n"))

    checks = [
        ("hidden startup", disable("input.never.includes(key) && active(data[key])"),
         audit("startup", "node-options", "node-options=--title=550e8400-e29b-41d4-a716-446655440000\n")),
        ("relative TLS path", ("if (/^(?:\\/\\/.*:)?(?:certfile|keyfile)$/.test(key)", "if (false && /^(?:\\/\\/.*:)?(?:certfile|keyfile)$/.test(key)"),
         audit("relative_tls_file", "//example.invalid/:certfile", "//example.invalid/:certfile=./relative.pem\n")),
        ("workspace by config", ("if (['workspace', 'workspaces', 'include-workspace-root'].includes(key)", "if (false && ['workspace', 'workspaces', 'include-workspace-root'].includes(key)"),
         audit("setting", "workspace", "workspace=fixture\n")),
        ("cache destination", disable("get('cache') !== input.cache"), audit("startup", "cache", cache="/wrong")),
        ("log destination", disable("get('logs-dir') !== input.logs"), audit("startup", "logs-dir", logs="/wrong")),
        ("pinned no workspaces", disable("input.pinNoWorkspaces && get('workspaces') !== false"), audit("invariant", "workspaces", pinNoWorkspaces=1)),
        ("frozen package-lock-only", disable("phase === 'frozen' && !input.lockOnly && get('package-lock-only') === true"),
         audit("setting", "package-lock-only", "package-lock-only=true\n")),
        ("global mode", disable("get('global') === true || get('location') === 'global'"), audit("setting", "global", "global=true\n")),
        ("local prefix", disable("path.resolve(cfg.localPrefix) !== process.cwd()"),
         audit("invariant", "prefix", frozenArgv=[*doc["frozenArgv"], f"--prefix={snap}"])),
        ("install strategy", disable("get('install-strategy') != null && get('install-strategy') !== 'hoisted'"),
         audit("setting", "install-strategy", "install-strategy=nested\n")),
        ("release window", disable("get('min-release-age') !== input.cooldownDays"),
         audit("setting", "min-release-age", cooldownDays=3)),
        ("release exclusions", disable("!Array.isArray(excludes) || !equal(excludes.filter((x) => x !== '').sort(), input.cooldownExcludes)"),
         audit("setting", "min-release-age-exclude", cooldownExcludes=["wrong"])),
    ]
    for key, value, condition in [
        ("package-lock", "false", "get('package-lock') !== true"),
        ("save", "false", "get('save') === false"),
        ("dry-run", "true", "get('dry-run') !== (phase === 'frozen-check')"),
        ("legacy-peer-deps", "true", "get(key) === true"),
        ("strict-peer-deps", "true", "get(key) === true"),
        ("force", "true", "get(key) === true"),
        ("before", "2030-01-01", "get('before') != null"),
    ]:
        checks.append((key, disable(condition), audit("setting", key, f"{key}={value}\n")))

    for key, good, bad in [
        ("ignore-scripts", "true", "false"), ("audit", "false", "true"), ("fund", "false", "true"),
        ("git", "input.git", "/bin/true"), ("allow-git", "'none'", "all"),
        ("replace-registry-host", "'never'", "always"), ("logs-max", "0", "1"),
    ]:
        needle = f"['{key}', {good}]"
        old = needle + "," if needle + "," in original else ", " + needle
        overrides = {}
        for phase in ("projectionArgv", "frozenArgv"):
            relevant = doc[phase]
            overrides[phase] = [arg for arg in relevant
                                if arg not in (f"--{key}", f"--no-{key}") and not arg.startswith(f"--{key}=")]
            overrides[phase].append(f"--{key}={bad}")
        checks.append((f"pinned {key}", (old, ""), audit("invariant", key, **overrides)))
    for row in checks:
        check(*row)


if __name__ == "__main__":
    main()
