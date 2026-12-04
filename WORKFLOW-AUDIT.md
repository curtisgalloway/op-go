<!--
SPDX-FileCopyrightText: 2026 Curtis Galloway
SPDX-License-Identifier: Apache-2.0
-->

# Workflow security audit

**Terms:** zizmor is a static checker for GitHub Actions workflow files. A
finding's *persona* is how strict the check is: `regular` (the default, used
in CI) or `auditor` (also shows low-value findings). See
[GLOSSARY.md](GLOSSARY.md).

zizmor runs alongside actionlint. actionlint checks that workflows are well
formed; zizmor looks for security problems such as overly broad permissions,
template injection, cache poisoning, and credentials left on disk.

## Running it

CI's `release-infrastructure` job runs it on every push, as an advisory step
(`continue-on-error`): a finding shows in the log and annotations but does not
fail the build. To run it locally (installing the tool needs network access;
the audit itself does not):

```sh
uvx zizmor@1.31.1 --offline --strict-collection .github/workflows/*.yml
```

`--offline` turns off network access and the online-only audits, so it is not
the full online scan. It needs no GitHub token. To see the findings the
default persona hides, add `--persona=auditor`.

## Limits

zizmor reads the workflow files only. It does not read the shell scripts they
call (`scripts/`, `packaging/scripts/`; shellcheck covers those), and a clean
scan does not prove the release contract in [RELEASING.md](RELEASING.md): that
a manual dispatch is a dry run and only a tag push publishes. The release
tests and review still cover that.

## Baseline (zizmor 1.31.1, 2026-12-04)

Default persona: 4 findings, all fixed. Nothing is suppressed in config.

| Finding | Where | Disposition |
| --- | --- | --- |
| artipacked | `ci.yml`, both checkouts | Fixed: `persist-credentials: false`. |
| cache-poisoning | `release.yml`, setup-go in the linux and macos jobs | Fixed: `cache: false` in jobs that build published artifacts. |

Auditor persona, after those fixes: 18 findings, accepted for now.

| Finding | Count | Disposition |
| --- | --- | --- |
| excessive-permissions | 0 | Every workflow sets `contents: read` at the top and widens per job. |
| template-injection | 0 | Workflow inputs and refs reach scripts through `env:`, not `${{ }}` inside `run:`. |
| secrets-outside-env | 2 | Accepted. `APT_SIGNING_KEY` (docs.yml) and `HOMEBREW_TAP_DISPATCH_TOKEN` (release.yml `update-channels`) are repository secrets. Moving each into a GitHub environment is a candidate follow-up; it needs repository settings, not a file change. |
| undocumented-permissions | 3 | Accepted: the job-level `permissions:` blocks in docs.yml `deploy` and release.yml `publish` and `update-channels` are named for what the job does. |
| concurrency-limits | 1 | Accepted: CI has no `concurrency:`; overlapping runs only cost runner time. |
| anonymous-definition | 12 | Accepted: jobs without a `name:` (informational). |

Before making the step blocking, review new findings against this table and
fix them, or add a narrowly scoped suppression with its reason here.
