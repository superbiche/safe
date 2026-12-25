"""Exercise the actual lane probe with the selected npm's loader, offline."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

STAGE_GUARD = "if (key || !equal(configFiles(stage.cfg), expected))"
STAGE_DISABLED = "if (false)"
TOKEN_EXCEPTION = "if (name === 'NPM_TOKEN' || name === 'NODE_AUTH_TOKEN') return false"
TOKEN_PREFIX = TOKEN_EXCEPTION.replace("name === 'NPM_TOKEN'", "name.startsWith('NPM_TOKEN')")
GLOBAL_AUTHORITY = (" && defaultGlobalFile(cfg)", "")


def main():
    mutations = {"--disable-stage": (STAGE_GUARD, STAGE_DISABLED),
                 "--remove-token-exception": (TOKEN_EXCEPTION, ""),
                 "--widen-token-exception": (TOKEN_EXCEPTION, TOKEN_PREFIX),
                 "--disable-global-authority": GLOBAL_AUTHORITY}
    if sys.argv[1] in mutations:
        path = Path(sys.argv[2])
        text = path.read_text()
        old, new = mutations[sys.argv[1]]
        if text.count(old) != 1:
            sys.exit(f"{sys.argv[1]} no longer identifies one check")
        path.write_text(text.replace(old, new, 1))
        return
    node, npm_dir, script, scratch, never = sys.argv[1:]
    original = Path(script).read_text()
    with tempfile.TemporaryDirectory(dir=scratch) as root:
        run_cases(node, npm_dir, original, Path(root), never.splitlines())


def run_cases(node, npm_dir, original, root, never):
    home, snap, proj, frozen, stage = (root / name for name in ("home", "snapshot", "projection", "frozen", "stage"))
    for directory in (home, snap, proj, frozen, stage):
        directory.mkdir()
        (directory / "package.json").write_text('{"name":"audit-fixture","version":"1.0.0"}\n')
    user_rc = home / ".npmrc"
    probe = root / "probe.cjs"
    audit_out, stage_input = root / "audit.json", root / "stage.json"
    cache, logs = str(root / "cache"), str(root / "logs")
    argv = ["--ignore-scripts", "--no-audit", "--no-fund", "--git=/bin/false", "--allow-git=none",
            "--replace-registry-host=never", "--logs-max=0", f"--cache={cache}", f"--logs-dir={logs}",
            "--min-release-age=0", "--min-release-age-exclude="]
    doc = dict(snap=str(snap), proj=str(proj), frozen=str(frozen), cache=cache, logs=logs, names=[],
               git="/bin/false", cooldownDays=0, cooldownExcludes=[], pinNoWorkspaces=0, lockOnly=0,
               projectionArgv=["install", "--package-lock-only", *argv], frozenArgv=["ci", *argv],
               never=never, audit=str(audit_out))
    auth = "//example.invalid/:_authToken"

    def run(mode, config, rc="", env=None, npm_path=npm_dir):
        user_rc.write_text(rc)
        result = subprocess.run([node, str(probe), str(npm_path), mode], input=json.dumps(config),
                                text=True, capture_output=True, timeout=15, cwd=snap,
                                env={"HOME": str(home), "PATH": "/usr/bin:/bin", **(env or {})})
        reply = json.loads(result.stdout) if result.stdout else {}
        if mode == "config-discover":
            # The ages npm would apply on its own are no part of the policy.
            for key in ("age", "ageExcludes"):
                reply.pop(key, None)
        return result.returncode, reply

    def matches(result, cause, key):
        status, reply = result
        return status == 0 and reply.get("cause") == cause and reply.get("key") == key

    def audit(cause, key, rc="", **overrides):
        return lambda: matches(run("config-audit", doc | overrides, rc), cause, key)

    def discover(cause, key, rc="", env=None, options=()):
        return lambda: matches(run("config-discover", {"argv": ["install", *options]}, rc, env), cause, key)

    def disable(condition):
        return "if (" + condition + ")", "if (false && (" + condition + "))"

    def check(name, mutation, case, fixture=lambda source: source, mutant_pass=None):
        baseline = fixture(original)
        probe.write_text(baseline)
        if not case():
            sys.exit(f"{name}: production probe failed")
        old, new = mutation
        if baseline.count(old) != 1:
            sys.exit(f"{name}: mutation no longer identifies one check")
        try:
            probe.write_text(baseline.replace(old, new, 1))
            if case():
                sys.exit(f"{name}: mutation survived")
            if mutant_pass is not None and not mutant_pass():
                sys.exit(f"{name}: mutation failed without exercising the bypass")
        finally:
            probe.write_text(baseline)
        if not case():
            sys.exit(f"{name}: restored probe failed")
        probe.write_text(original)
        print(f"{name}: production pass, mutation fails, restored pass", flush=True)

    def inject(source, anchor, code):
        if source.count(anchor) != 1:
            sys.exit("config race fixture no longer identifies one injection point")
        return source.replace(anchor, anchor + "\n    " + code, 1)

    def with_project_configs(case, *directories, contents="fetch-retries=7\n"):
        def test():
            paths = [directory / ".npmrc" for directory in directories]
            for path in paths:
                path.write_text(contents)
            try:
                return case()
            finally:
                for path in paths:
                    path.unlink()
        return test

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
    # npm names the entries of its cache by the address it asked: the lane keeps no cache where an address holds a password.
    def told(expected, rc):
        status, reply = run("config-audit", doc, rc)
        return status == 0 and "cause" not in reply and reply.get("credentialsInURL") is expected
    check("credentials in a registry's address", ("url.username !== '' || url.password !== ''", "false"),
          lambda: told(True, "@corp:registry=https://user:fixture@npm.corp.example/\n")
          and told(True, "registry=https://user:fixture@npm.corp.example/\n")
          and told(True, "@corp:registry=https://token@npm.corp.example/\n")
          and told(False, "@corp:registry=https://npm.corp.example/\n//npm.corp.example/:_authToken=fixture\n"))
    prefix = root / "redirect"
    (prefix / "etc").mkdir(parents=True)
    (prefix / "etc/npmrc").write_text(auth + "=${FIXTURE_TOKEN}\n")
    discover_input = {"argv": ["install"]}
    def selected_global_name(rc="", env=None):
        return lambda: run("config-discover", discover_input, rc, env) == (0, {"names": ["FIXTURE_TOKEN"]})

    prefix_check = ("['default', 'builtin'].includes(cfg.find('prefix'))", "true")
    check("redirected global npmrc", prefix_check,
          discover("alternate_config", auth, f"prefix={prefix}\n"),
          mutant_pass=selected_global_name(f"prefix={prefix}\n"))
    prefix_env = {"npm_config_prefix": str(prefix)}
    check("environment prefix selects global npmrc", prefix_check,
          discover("alternate_config", auth, env=prefix_env), mutant_pass=selected_global_name(env=prefix_env))
    global_env = {"npm_config_globalconfig": str(alternate)}
    check("environment selector grants no global names", GLOBAL_AUTHORITY,
          discover("alternate_config", auth, env=global_env), mutant_pass=selected_global_name(env=global_env))
    check("user selector grants no global names", GLOBAL_AUTHORITY,
          discover("alternate_config", auth, f"globalconfig={alternate}\n"),
          mutant_pass=selected_global_name(f"globalconfig={alternate}\n"))
    project_selector = f"globalconfig={alternate}\n"
    project_refused = with_project_configs(
        lambda: run("config-discover", discover_input) ==
        (0, {"cause": "alternate_config", "key": auth, "variable": "FIXTURE_TOKEN", "layer": "global"}),
        snap, contents=project_selector)
    # Dropping project from the raw check alone still leaves the default
    # slot check. Model a project-specific grant that bypasses both checks.
    authority_start = "const defaultGlobalFile = (cfg) => {"
    check("project selector grants no global names",
          (authority_start, authority_start + "\n    if (rawHasKey(cfg, 'project', 'globalconfig') === true) return true"),
          project_refused,
          mutant_pass=with_project_configs(selected_global_name(), snap, contents=project_selector))
    ordinary = root / "ordinary-global.npmrc"
    ordinary.write_text("fetch-retries=7\n")
    status, reply = run("config-audit", doc, env={"npm_config_globalconfig": str(ordinary)})
    observed_file = reply.get("files", {}).get("global")
    if status != 0 or not observed_file or observed_file[1] != str(ordinary.stat().st_ino):
        sys.exit("selected ordinary global configuration was not accepted and audited")
    print("environment-selected ordinary global configuration is audited and accepted", flush=True)

    builtin = root / "npm"
    builtin.mkdir()
    (builtin / "node_modules").symlink_to(Path(npm_dir) / "node_modules", target_is_directory=True)
    (builtin / "npmrc").write_text(f"globalconfig={alternate}\n")
    if run("config-discover", discover_input, npm_path=builtin) != (0, {"names": ["FIXTURE_TOKEN"]}):
        sys.exit("builtin-selected global configuration did not grant its name")
    status, reply = run("config-audit", doc | {"names": ["FIXTURE_TOKEN"]}, npm_path=builtin)
    if status != 0 or "files" not in reply:
        sys.exit("builtin-selected global configuration was not accepted")
    print("builtin-selected global configuration grants its name and is audited", flush=True)
    check("missing raw selector evidence fails closed",
          ("rawHasKey(cfg, layer, 'globalconfig') === false", "rawHasKey(cfg, layer, 'globalconfig') !== true"),
          lambda: matches(run("config-discover", discover_input, npm_path=builtin), "alternate_config", auth),
          fixture=lambda source: source.replace("await cfg.load()\n    return cfg", "await cfg.load()\n"
                                                "    Object.defineProperty(cfg.data.get('env'), 'raw', { value: null })\n"
                                                "    return cfg", 1))
    for key, cause in (("os", "setting_expansion"), ("node-options", "startup")):
        check(f"runtime-only expansion {key}", disable("!runtimeSetting.test(rawKey)"),
              discover(cause, key, key + "=${FIXTURE_TOKEN}\n"))
    check("registry expansion", ("const runtimeSetting = /^(?:", "const runtimeSetting = /^(?:registry|"),
          discover("setting_expansion", "registry", "registry=https://${FIXTURE_HOST}/\n"))

    for name in ("NPM_TOKEN", "NODE_AUTH_TOKEN"):
        check(f"exact exception {name}", (TOKEN_EXCEPTION, ""),
              lambda: run("config-discover", {"argv": ["install"]}, f"{auth}=${{{name}}}\n") ==
              (0, {"names": [name]}))
    check("exception does not match NPM_TOKEN prefix",
          (TOKEN_EXCEPTION, TOKEN_PREFIX),
          discover("control_variable", auth, auth + "=${NPM_TOKENS}\n"))
    check("registry key path and userinfo redacted in label",
          ("if (label.startsWith('//')) {", "if (false && label.startsWith('//')) {"),
          lambda: (
              matches(run("config-discover", discover_input,
                          "//registry.example/MADEUP_PATH_TOK/:_authToken=${PWD}\n"),
                      "control_variable", "//registry.example/.../:_authToken")
              and matches(run("config-discover", discover_input,
                              "//user:MADEUP_USER_TOK@registry.example:8443/:_authToken=${PWD}\n"),
                          "control_variable", "//registry.example:8443/:_authToken")
              and matches(run("config-discover", discover_input,
                              "//bad host/MADEUP_BAD_TOK/:_authToken=${PWD}\n"),
                          "control_variable", "(unprintable)")
          ))
    check("a key with a slash that is not a registry key is not printed",
          ("return /^[A-Za-z0-9_@.:-]+$/.test(label) ? label : '(unprintable)'",
           "return /^[A-Za-z0-9_@./:-]+$/.test(label) ? label : '(unprintable)'"),
          lambda: matches(run("config-discover", discover_input,
                              "https://registry.example/MADEUP_SCHEME_TOK/:_authToken=${PWD}\n"),
                          "control_variable", "(unprintable)"))

    checks = [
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
    startup_values = {"node-options": "--title=550e8400-e29b-41d4-a716-446655440000",
                      "script-shell": "/bin/sh", "onload-script": "/fixture.cjs",
                      "extension-file": "/fixture.json"}
    startup_guard = disable("input.never.includes(key) && active(data[key])")
    # Cache and logs-dir use the effective pins above.
    selector_guard = ("if (input.never.includes(key) && (rawHasKey",
                      "if (false && input.never.includes(key) && (rawHasKey")
    assert set(never) == set(startup_values) | {"cache", "logs-dir", "globalconfig", "userconfig"}
    for key in never:
        if key in startup_values:
            checks.append((f"never key {key}", startup_guard,
                           audit("startup", key, f"{key}={startup_values[key]}\n")))
        elif key in ("globalconfig", "userconfig"):
            empty_file = root / "empty.npmrc"
            empty_file.touch()
            selector_rc = f"{key}={empty_file}\n"
            check(f"never key {key}", selector_guard, lambda:
                  run("config-audit", doc, selector_rc) ==
                  (0, {"cause": "startup", "key": key, "layer": "user"}),
                  mutant_pass=lambda: "files" in run("config-audit", doc, selector_rc)[1])
    project_startup = ("if (['global', 'user', 'project'].includes(layer))",
                       "if (['global', 'user'].includes(layer))")
    for key in ("globalconfig", "userconfig"):
        selector_rc = f"{key}={empty_file}\n"
        check(f"project startup key {key}", project_startup, with_project_configs(
            lambda: run("config-audit", doc) == (0, {"cause": "startup", "key": key, "layer": "project"}),
            snap, proj, frozen, contents=selector_rc),
            mutant_pass=with_project_configs(lambda: "files" in run("config-audit", doc)[1],
                                             snap, proj, frozen, contents=selector_rc))
    for key, value, condition in [
        ("package-lock", "false", "get('package-lock') !== true"),
        ("save", "false", "get('save') === false"),
        ("dry-run", "true", "get('dry-run') !== (phase === 'frozen-check')"),
        ("before", "2030-01-01", "get('before') != null"),
    ]:
        checks.append((key, disable(condition), audit("setting", key, f"{key}={value}\n")))

    # The settings the lane hands to both npm runs: the audit takes them.
    for key in ("legacy-peer-deps", "strict-peer-deps", "force"):
        status, reply = run("config-audit", doc, f"{key}=true\n")
        if status != 0 or "files" not in reply or reply.get("legacyPeers") != (key == "legacy-peer-deps"):
            sys.exit(f"{key}: a setting the lane carries was not accepted")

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

    check("name absent from discovery", disable("observed.names.some((name) => !input.names.includes(name))"),
          audit("changed_config", "userconfig", auth + "=${FIXTURE_TOKEN}\n"))
    # Exercise the PWD backstop after the independent control gate. Only
    # this test's input probe bypasses that earlier refusal.
    check("synthesized PWD changes a credential",
          ("return key ? { issue: { cause: 'parity', key } }", "return false ? { issue: { cause: 'parity', key } }"),
          lambda: matches(run("config-audit", doc | {"names": ["PWD"]}, auth + "=${PWD}\n", {"PWD": str(snap)}),
                          "parity", auth),
          fixture=lambda source: source.replace(" || control(name)", "", 1))
    check("snapshot differs from projection", disable("projectionDifference"),
          with_project_configs(audit("projection_parity", "fetch-retries"), proj, frozen))
    check("projection differs from frozen installation", disable("frozenDifference"),
          with_project_configs(audit("frozen_parity", "fetch-retries"), frozen))
    # Supply a different setting only at the frozen-check read boundary.
    # Keep npm's loader and the equality checks unchanged.
    check("frozen check differs from frozen installation", disable("checkDifference"),
          audit("frozen_parity", "fetch-retries"), fixture=lambda source:
          inject(source, "const load = async (cwd, argv, pwd) => {",
                 "if (argv[1] === '--dry-run') argv = [...argv, '--fetch-retries=7']"))
    check("operator file changes during identity collection",
          ("if (!equal(files, configFiles(snap.cfg)) || !equal(files, configFiles(frozen.cfg)) || !equal(files, configFiles(frozenCheck.cfg)))",
           "if (false)"), audit("changed_config", "userconfig"), fixture=lambda source:
          inject(source, "const files = configFiles(proj.cfg)",
                 "fs.renameSync(" + json.dumps(str(user_rc)) + ", " + json.dumps(str(home / "previous")) + "); "
                 "fs.writeFileSync(" + json.dumps(str(user_rc)) + ", '')"))

    def stage_case(change, refuses):
        status, reply = run("config-audit", doc, "fetch-retries=4\n")
        if status != 0 or "files" not in reply:
            return False
        audit_out.write_text(json.dumps(reply))
        stage_input.write_text(json.dumps(doc))
        change()
        try:
            result = subprocess.run([node, str(probe), npm_dir, "config-stage", str(stage_input),
                                     "/bin/echo", "STAGED-COMMAND-RAN"], cwd=stage, text=True,
                                    capture_output=True, timeout=15, env={"HOME": str(home), "PATH": "/usr/bin:/bin"})
        finally:
            (stage / ".npmrc").unlink(missing_ok=True)
        if refuses:
            return (result.returncode == 100 and not result.stdout
                    and "npm staging configuration differs" in result.stderr)
        return result.returncode == 0 and result.stdout == "STAGED-COMMAND-RAN\n"

    def replace_user_rc(content):
        replacement = home / "replacement"
        replacement.write_text(content)
        replacement.replace(user_rc)

    if not stage_case(lambda: None, refuses=False):
        sys.exit("unchanged staging configuration did not run the command")
    print("unchanged staging configuration runs the command", flush=True)
    for name, change in (
        ("staging user npmrc gained a setting", lambda: replace_user_rc("fetch-retries=4\nfetch-timeout=1234\n")),
        ("staging user npmrc replaced with identical bytes", lambda: replace_user_rc("fetch-retries=4\n")),
        ("staging user npmrc gained a startup setting", lambda: replace_user_rc("node-options=--title=x\n")),
        ("staging project npmrc gained a setting", lambda: (stage / ".npmrc").write_text("fetch-retries=7\n")),
        ("staging project npmrc expands a variable", lambda: (stage / ".npmrc").write_text(auth + "=${FIXTURE_TOKEN}\n")),
    ):
        check(name, (STAGE_GUARD, STAGE_DISABLED), lambda: stage_case(change, refuses=True))


if __name__ == "__main__":
    main()
