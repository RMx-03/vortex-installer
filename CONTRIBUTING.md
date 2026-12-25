# Contribution and Git standards

This repository follows the [Vortex contribution standards](https://github.com/RMx-03/Vortex/blob/main/CONTRIBUTING.md) and [code-quality standards](https://github.com/RMx-03/Vortex/blob/main/CODE_QUALITY.md). The rules below are the ones that apply here, plus the differences.

## Scope and approval

Keep each change small enough to explain and verify, without unrelated cleanup. Stage only named files and inspect the entire staged diff before committing. Approval of one task does not authorize the next task, a push or a PR. No change here may enable live downloads, installation or production trust without its own explicit approval.

## Exact bytes

Checksums in the code cover the exact bytes of some files, including line endings. Keep `.gitattributes` as it is and preserve each file's existing line endings. A change to `inventories/wheel-inventory.json` or `installer_guard/limit_exec.py` needs the matching checksum and tests updated in the same commit.

## Branches

`feat/<component>-<scope>`, `fix/<component>-<scope>`, `refactor/<component>-<scope>`, `perf/<component>-<scope>`, `test/<component>-<scope>`, `docs/<topic>`, `chore/<scope>`. Use lowercase letters and digits, with single hyphens between groups.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `<type>(<scope>): <imperative description>`. The scope is required, the description starts with a lowercase letter or digit, and the complete subject is at most 72 characters. Allowed types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `chore`, `build`, `ci`.

Never add unsolicited co-author trailers, coding-assistant attribution or generation metadata. Keep Git author metadata truthful.

## Pull requests

Use the [PR template](.github/PULL_REQUEST_TEMPLATE.md). Keep each PR to one task, give exact commands and observed results, and mark checks that were not run NOT VERIFIED.

## Verification

The test command and its requirements are in the [README](README.md#running-the-tests). A complete run reports 145 tests with no skips. The `Guard tests` workflow runs the same tests on GitHub and starts only by hand, so a push or PR does not run them. Report the run you started. This repository has no publication scanner yet, so do not claim that check.

## Source and documentation boundaries

Publish only the guard code, its tests, the inventories they need and neutral technical documentation. Keep internal notes, reviews, plans, approvals, signing keys, credentials and downloaded packages out of Git. Use synthetic secrets in negative tests. A safe latest tree does not erase a private file from earlier commits, so review the outgoing history as well.
