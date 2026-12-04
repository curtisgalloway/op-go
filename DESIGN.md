# Token handling and command execution

**Terms:** The *service-account token* authenticates to selected 1Password vaults.
The *SDK* is the official Go library. *exec* replaces the launcher process with
the requested program. Keychain and Secret Service are operating-system
credential stores. See [GLOSSARY.md](GLOSSARY.md).

This design is implemented as a development CLI. Platform integration and
packaging must be verified before publishing release security claims. See
[VALIDATION.md](VALIDATION.md) for observed evidence and remaining checks.

## Objective and boundary

Keep the service-account token out of constructed arguments and environments,
including enrollment. Read it directly into memory, pass it directly to the SDK,
and replace the launcher after resolving all requested values. Application
secrets still enter the target environment and remain observable through process
inspection. Same-user malicious code, privileged inspection, debuggers, memory
dumps, and compromised credential stores are outside this protection.

If OP_SERVICE_ACCOUNT_TOKEN is inherited, credential operations must refuse to
proceed and explain how to start from a clean environment. Rejection cannot undo
exposure that already occurred, including exposure in an ancestor process.
Do not claim that unsetting the variable erases the initial environment.

## Credential sources

- macOS: access Keychain through native APIs, including enrollment; never pass
  the token to the `security` command as an argument. Verify item access controls,
  unlock behavior, signing identity, and access after a signed binary upgrade.
- Linux desktop: access Secret Service directly. Require an available session
  service and unlocked collection. No automatic plaintext fallback.
- Headless Linux: explicitly selected, read-only protected-file source. Verify
  ownership and permissions on the opened descriptor, reject symlinks and
  nonregular files, cap input size, and require no group/other access. This is
  filesystem protection, not encryption. External provisioning is responsible
  for the file's lifecycle; system-managed credentials are a suitable candidate.

Enrollment accepts hidden terminal input or an explicitly requested stdin mode.
Never accept the token as a command-line flag or environment fallback. Overwrite
requires explicit consent. Absent or locked stores must produce actionable,
nonsecret errors without waiting indefinitely for an unattended prompt. Do not
claim a stored token is valid unless a documented harmless check has succeeded.
Run and doctor never request an operating-system unlock prompt. On Linux,
interactive enrollment may offer to unlock an existing GNOME login keyring;
the user must confirm because unlocking also exposes its other credentials to
applications running as that user. Explicit `unlock` reads the password from a
terminal with echo disabled. Piped enrollment never unlocks. Other providers
must be unlocked separately. No command opens a graphical unlock dialog.

GNOME terminal unlock requires the existing default collection to be the login
keyring. It checks that GNOME Keyring and Secret Service share a bus owner and
that GNOME's private password-unlock extension has the expected method signature.
A short-lived worker sends the password in a Secret Service session to that
unique bus owner, then checks the original collection's lock state. Passwords
travel through private worker pipes and the authenticated local bus, never
arguments or environments. As with token retrieval, same-user bus inspection
is outside the threat model. The extension is not a stable API; unsupported
services are refused before requesting a password. The command makes one attempt,
never retries authentication, and does not configure services or automatic unlocking.
Provider restarts or concurrent keyring changes can invalidate these checks;
same-user malicious interference remains outside the protection boundary.
Use short-lived self-invoked helpers with private request/response pipes for
all store calls, including file reads; kill and reap them on timeout, without token arguments,
environment variables, or standard-output transport. Bound credential-store operations to 5 seconds and SDK authentication/resolution
to a configurable total timeout, default 30 seconds. Verify the selected APIs
can enforce these bounds before shipping. Doctor is offline by default and
must not retrieve token values to check setup.

Enrollment and removal support dry-run without retrieving or writing tokens.
Removal and overwrite require --yes or explicit terminal confirmation. Token
stdin cannot double as confirmation input. Without a terminal or the required
flag, return usage error 2 rather than prompt. The file source is read-only;
enrollment/removal apply only to operating-system stores.

## Resolution and environment

Use the official Go SDK's direct token authentication and secret-resolution APIs.
Pin the chosen SDK version after verifying packaging, architectures, and Linux
runtime requirements. Audit native dependencies; do not assume a pure Go build.

Define a small environment-file grammar: blank lines, full-line comments,
ASCII shell-style variable names, and KEY=value entries. No shell evaluation,
variable expansion, multiline values, or embedded references. Values are literal;
only a complete value beginning with op:// is resolved. Reject duplicate keys,
NUL bytes, malformed lines, and reserved credential variables. Replace vault and
item names outside the SDK grammar (such as `&` or `:`) with IDs, matched by
exact, case-sensitive title from the vault and item lists before resolution; a
missing or ambiguous match fails closed. Listing returns titles and IDs, never
field values. Reject other unsupported reference-name characters locally and
direct the user to component IDs; percent-encoding does not escape unsupported
names in the SDK grammar. For v1, quote characters, #, $, and backticks in values are literal, not syntax;
only full-line comments are recognized. Preserve the value after the first =,
except the line terminator. Reject export prefixes and whitespace around keys.
Support one explicitly supplied environment file initially; its entries override
inherited values. Do not silently inherit syntax from a dotenv dependency.
Resolve all references before execution; any failure prevents command launch.
Use the SDK structured `ResolveAll` response for one reference at a time, preserving
sequential fail-fast behavior without retries. Classify only known error tags;
never infer categories by matching raw provider text. Missing or ambiguous
references return status 3, malformed references return 2, and unclassified
resolution failures return 20. Missing or contradictory SDK responses also fail
closed. Empty successful values remain valid. Check cancellation before credential
access, SDK initialization, and each resolution; stop further lookups if a
resolver returns after timeout. When a result and the SDK deadline are both
ready, check the deadline before accepting the result.

Build the child environment deliberately. Never add the token, and remove known
1Password authentication variables: OP_SERVICE_ACCOUNT_TOKEN, OP_CONNECT_TOKEN,
and every variable whose name begins OP_SESSION_. Reject that same set as
file-provided keys. This list covers service-account, Connect, and CLI session
credentials; arbitrary renamed credentials cannot be detected and are outside
this guarantee. Resolve the executable using the original
PATH before applying file-provided overrides. Errors identify the operation and
line number, never the input value, SDK error payload, or resolved secret.

## Command execution

Use exec for run: no long-lived token-bearing supervisor, signal forwarding, or
output capture. Close SDK resources when supported and ensure unintended file
descriptors cannot survive exec. Release tests must inspect descriptor inheritance
on both operating systems. Do not promise secure erasure of Go strings or SDK
copies. Successful exec discards the launcher's address space.

Launcher failures before exec use the normal documented error-code contract.
Launcher-generated failures never use 125–255. Executable-not-found and
not-executable failures before exec map to missing-precondition code 3. Help
and embedded, version-stamped --skill must list the actual launcher codes.
After exec, the target owns output, exit status, and signal behavior. This is an
explicit exception to the usual subprocess-status translation convention.
Run rejects --json: management commands (doctor, enrollment, removal, and
standalone dry-run) provide single-document JSON instead. This deliberate run
exception avoids a flag whose successful output is not JSON. Before exec,
run failures are plain diagnostics on stderr. Management data goes to stdout
and diagnostics to stderr. Status alone cannot disambiguate a launcher failure
from an identically numbered target failure; offline checks do not guarantee
later execution will succeed. Dry-run must be a
separate nonexecuting path, without token retrieval or secret resolution, and
must not print values. No output masking is promised; targets may print secrets.

## Scope and evidence required

The initial implementation targets run, enrollment/removal, offline doctor,
version, and embedded --skill. One credential identity is enough initially.
No daemon, broker, custom encryption format, Windows support, or shell syntax.

Required evidence includes SDK packaging on each supported platform; Keychain
creation, locked access, and upgrades; unavailable/locked Secret Service;
protected-file checks; parser rejection cases; sentinel-value redaction tests;
all-or-nothing resolution; child environment and descriptor inspection; and
exit/signal behavior. Automated tests use fake credentials. Real-store tests
must be separately authorized and use dedicated test items.

## References

- [Official SDK setup](https://www.1password.dev/sdks)
- [Official Go SDK source](https://github.com/1Password/onepassword-sdk-go)
- [macOS ps documentation](https://raw.githubusercontent.com/apple-oss-distributions/adv_cmds/main/ps/ps.1)
- [Linux process environment documentation](https://man7.org/linux/man-pages/man5/proc_pid_environ.5.html)
