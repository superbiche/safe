# External Dependencies

`safe` does not install its scanner dependencies automatically.

This is intentional. A security tool cannot establish trust in the binaries it
uses by downloading and running upstream installers on the user's behalf.

## The tools of the system

safe is one static program. It starts, reports, keeps its stores and removes itself without any other program. What it does start of the system is in
`share/tools.list`, looked up in `/usr/bin` and `/bin` only. A feature that needs a missing tool refuses and names the package:

| Tool | What needs it |
| --- | --- |
| `bash` | the PATH wrappers, and the installer of a release. The installer refuses without it |
| `curl` | the Socket, OSV, KEV and registry checks that use it report missing evidence without it. Sas reads public registries, archives and OSV directly over HTTPS |
| `git` | the project lane, `safe install --reuse`, `safe ref`, `safe release follow` |
| `gpg` | signed releases and signed statements |
| `tar` | `safe release follow` |
| `podman` | the sandbox of `safe run` |
| `ssh`, `scp` | auditing a remote machine |
| `systemctl` | the timers |
| `ps` | the process check of `safe audit ioc` |
| `date` | a date in words given to `--since` (`last tuesday`) |
| `cp` | `safe install --reuse` |
| `getent` | finding the operator's home when `/etc/passwd` does not hold it |
| `env`, `sh`, `true` | a package manager behind `mise exec` |
| `mv`, `ln`, `rm`, `sudo` | `safe run link` (`sudo` for a directory of the system) |

`install.sh` also needs Go, and `readlink`, `mkdir`, `mktemp`, `rm` and `stat` to build the program.

A remote machine that `safe audit` scans needs an SSH server, `sh`, and `uname`, `mktemp`, `chmod` and `rm`: safe copies its own program there for the time of the
scan. A process check of `safe audit ioc` needs `ps` there too, and the copy fails with a message that says what to change when the temporary directory of the account
cannot run a program.

## Scanners and package managers

`safe audit` can use these external tools when they are already available. The scanners (OSV-Scanner, Syft, Grype, Socket CLI, govulncheck,
cargo-audit, pip-audit) are found in the tool cache and the standard install directories, never on the caller's PATH; npm and Composer
are the caller's own and are found on its PATH (see [safe audit](safe-audit.md#how-a-scanner-is-resolved)):

| Tool | Purpose | Upstream |
| --- | --- | --- |
| OSV-Scanner | Vulnerability scanning through OSV data | <https://github.com/google/osv-scanner> |
| Syft | SBOM generation | <https://github.com/anchore/syft> |
| Grype | Vulnerability scanning from SBOMs and filesystems | <https://github.com/anchore/grype> |
| Socket CLI | Package behavioral and supply-chain signal | <https://docs.socket.dev/docs/socket-cli> |
| npm | Node package audit support through `npm audit` | <https://docs.npmjs.com/cli/commands/npm-audit> |
| Composer | PHP package audit support through `composer audit` | <https://getcomposer.org/doc/03-cli.md#audit> |
| govulncheck | Go vulnerability checks | <https://github.com/golang/vuln> |
| cargo-audit | Rust vulnerability checks | <https://github.com/rustsec/rustsec/tree/main/cargo-audit> |
| pip-audit | Python vulnerability checks | <https://github.com/pypa/pip-audit> |

The private-registry lane ([private registries](private-registries.md)) runs no
scanner: it asks the ecosystem's own client where it would fetch a private
name from (`npm config get`, `go env`, and `go mod edit -json` for the audit
line) and probes other Python indexes for a namesake with
`curl --netrc-optional`, so the client's own credentials apply and safe never
handles them.

Install these tools through a channel you trust. That may be an OS package
manager, a pinned release asset, a source build you reviewed, or an internal
tooling image. The right choice depends on your threat model.

Project scans require the core scanners and only the ecosystem audit tools for
ecosystems discovered in that project. Missing scanner coverage stops the scan by
default; if you explicitly continue, the affected tool is shown as `skipped` and
the result verdict is `WARN`.

JVM projects (`pom.xml`, `gradle.lockfile`) are covered by **OSV-Scanner
alone**: there is no dedicated JVM audit tool in the table above, and Socket has
no Maven tier, so a JVM audit is OSV-only and deliberately not command-gated.
See the JVM / Maven and Gradle section of [`safe audit`](safe-audit.md).

After installing tools, ask `safe` to detect them:

```bash
safe doctor
safe audit setup
```

To copy an already-audited scanner set to another machine, create a local bundle:

```bash
safe audit setup --create-bundle ./scanners.tar.gz
safe audit setup remote-a --bundle ./scanners.tar.gz
```

Scanners installed with mise are packed as the programs behind their shims.
Create bundles only from machines and binaries you have already chosen to trust.
safe reads and writes the bundle itself, on both machines. See [scanner setup](safe-audit.md#scanner-setup) for the accepted
archive members and temporary space requirements.
