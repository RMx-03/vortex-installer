# Vortex installer guard

**Experimental and unfinished. It cannot perform a real installation.**

This repository holds the offline safety checks intended for a future installer
of [Vortex](https://github.com/RMx-03/Vortex) dependencies. The tests are local and
never contact a real server. They use synthetic data, nine public root certificates
and public package metadata. The [test workflow](https://github.com/RMx-03/vortex-installer/actions/workflows/tests.yml)
shows whether the current files pass.
`production_transport` and the production stage entrypoints are unconditionally
disabled, and the certificate evidence described below is incomplete.

The code is bound to Vortex commit
`85cbe8f9bfc192792c97bc6b4669c7b106b47212` on the `feat/phase0-baseline` branch.
Publishing it does not authorize
acquisition, installation, production trust, live transport, Stage A or
model/GPU execution. Descriptive assessments, fixture keys, locks and successful
tests are never production capabilities.

Decision, review and evidence records are kept outside this repository. Where a
file here gives the SHA256 of a decision or names a private record, readers
cannot check that record themselves. "Reviewed" and "approved" refer to this
project's own private process. This code has had no external security audit.

Stages A, B and C are planned installation steps, and each needs separate approval.
Stage A would use uv to install only pip 26.3. Stage B would use that pip to
reinstall itself and check the install receipt it writes. Stage C would install the
full 43-package set.

| Path | Contents |
|---|---|
| `installer_guard/` | The guard code, controller lock and tests |
| `record_tools/` | The tool that prepares and checks the certificate records, with its tests and setup guide |
| `inventories/wheel-inventory.json` | The current 43-package inventory |
| `inventories/wheel-inventory-20261127.json` | An older inventory that the code must reject |
| `inventories/coverage-manifest.json` | The names of the 145 expected tests |

Paths below that start with `tests/` or name a single file are inside
`installer_guard/`.

## Running the tests

This command is adapted from the one used for the private version. The
[test workflow](https://github.com/RMx-03/vortex-installer/actions/workflows/tests.yml)
runs the same checks on GitHub, only when started by hand. The complete private
runs used Ubuntu under WSL with Python 3.14.4 and `cryptography` 46.0.5. The tests
need:

- x86-64 Ubuntu, or another Linux system with the same library layout
  (`/usr/lib/x86_64-linux-gnu` and `/usr/lib/python3.14`)
- systemd with cgroup v2, and unprivileged user namespaces allowed
- `/usr/bin/python3` as Python 3.14, also at `/usr/bin/python3.14`, with
  `cryptography` installed system-wide
- `/usr/bin/bwrap` and `/usr/bin/openssl`

Run it from the repository root as a normal user who can use `sudo`. The command
isolates the network. As an extra check, it stops if it would run as root or with an
IPv4 network route:

```sh
sudo systemd-run --unit=vortex-guard-tests --collect --wait --pipe --quiet \
  --uid="$(id -u)" --gid="$(id -g)" \
  --property=PrivateNetwork=yes --property=ProtectSystem=strict \
  --property=ProtectHome=read-only --property=PrivateDevices=yes \
  --property=PrivateTmp=yes --property=TemporaryFileSystem=/tmp:size=32M \
  --property=MemoryMax=256M --property=MemorySwapMax=0 --property=TasksMax=32 \
  --property=CPUQuota=100% --property=RuntimeMaxSec=55 \
  /usr/bin/python3 -B -E -s -c '
import os, sys, unittest
if os.geteuid() == 0 or len(open("/proc/net/route").readlines()) != 1:
    sys.exit("Refusing to run as root or with a network route")
root = sys.argv[1]
guard = root + "/installer_guard"
sys.path[:0] = [root, guard, guard + "/tests"]
suite = unittest.defaultTestLoader.discover(guard + "/tests")
result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(not result.wasSuccessful())
' "$PWD"
```

A complete run reports 145 tests with no skips. Do not set `PYTHONPATH`: the stage
tests reject it, along with proxy, `PIP_*` and `UV_*` variables. Keep the checkout
outside `/tmp` and `/var/tmp`, which this command replaces with empty folders.

## Exact CA compatibility

Retain the original 235,863-byte, 118-root candidate, SHA256
`2ef52ad56b4803e264045c915e55c236cbfa045b84b81efefc218a19eb44bd2b`.
This is the certifi 2026.10.23 bundle. It is not included here.
Do not filter, rewrite, reorder or export another bundle. Three reviewed
RSA/PKCS1v1.5/SHA1 self-signatures use mathematical verification only after exact
DER/SPKI and RSA-size matching. Six reviewed zero-serial roots require exact
DER/SPKI matches; unknown zero and all negative serial anchors are denied.
Warnings remain observable; no global warning suppression is allowed.

`ca_artifact.py` compiles those identities from the approved decision
SHA256 `9cbdb7d891d73c908c21412ce6e6987962e3e76dd7705b8744df0ab6a47f68d3`.
Old signed decisions are invalid under the new digest and source binding.
The historical distrust decision and all 20 DER / 11 SPKI incident exclusions
remain intact. Incident-root self-signature compatibility is a separate,
reject-only scope for already pinned roots; it never authorizes an anchor.
The original/cross-signed corpus, signature graph, independent publisher,
identity/reviewer authorities and native exclusive-TLS negatives remain required.
No supplied evidence can select an exception scope or add an identity.

This is not general SHA1 enablement: native leaf/intermediate TLS verification,
hostname/validity checks, critical extensions, BC/KU/EKU, duplicates and all
signed-evidence schemas are unchanged. A self-signature is not publisher or
source authentication. The nine DER records in
`tests/fixtures/reviewed-anchor-certificates.json` are immutable parser test data,
not a PEM or trust store. Real roots must never enter synthetic SSLContext tests.
Nineteen of the 20 historical certificate bodies and the authenticated publisher
records remain missing qualification gates; synthetic incident fixtures do not close
them.

## Separate controller contract, not an installed environment

`controller-lock.json` pins exactly cryptography 51.0.1, CFFI 2.1.1 (cp311), and
pycparser 3.12, with reviewed official filenames, URLs, sizes and SHA256 values.
Compressed total: 5,165,363 bytes. Every package and the controller remain
`qualified: false`. The three wheels were downloaded and matched these sizes and
hashes on 12 December 2026. They have not been installed or imported.
Use the exact preverified normal-GIL CPython 3.11.18 build 20261026 base, resolved
executable SHA256
`6145fea0259d56765987ab1c5a3bd82de22bacade83d34f356261376c4a5430e`.
No newer managed build, cp314 extension or system-site fallback is permitted.

The controller venv would be separate from the unchanged 43-wheel model environment.
The public Windows (25) and Linux (43) locks, pip 26.3 and requirements bytes are
unchanged. Never install controller dependencies into the model venv or include
that venv's site-packages on the controller path.

These files are a declarative qualification contract, not an enabled installer.
No live entrypoint consumes a lock as permission. A separately approved offline
qualification must validate closed key sets/types, source, Python identities,
exact three-package metadata, local mapping, byte lengths and hashes before use.
Malformed, duplicate-key, nonfinite, extra/missing-package, wrong-source, unverified
or stale inputs must stop qualification. Do not silently update qualified flags
or treat static JSON validation as native compatibility/provenance acceptance.

Before import, inspect full wheel inventories/RECORD/native ELF and reject
unapproved startup hooks, links or load paths. Recheck the cryptography PyPI
provenance and expected publisher/workflow/source. CFFI/pycparser attestations
were unavailable. The project owner accepted those two exact wheels on 13 December 2026
with that limitation recorded; their publisher provenance remains NOT VERIFIED,
never signature success. No substitute package/verifier or
system cryptography is approved by this contract.

## Future offline procedure: separate authorization required

The following is an approved-plan recipe, NOT permission or an executed result.
The three wheel files were inspected without running them. cryptography's PyPI
publish attestation was verified on 12 December 2026. CFFI and pycparser have no
attestation. The exact native/library map and confinement argv still need approval.
Do not execute replacement uv or create a venv during implementation.
uv 0.13.11 satisfies the advisory range and its build and release signatures were
verified, but it has not been run and malformed-wheel runtime qualification
remains NOT VERIFIED. Historical
uv 0.13.10 evidence cannot qualify its replacement.

A future qualified host must provide independently verified absolute UV_EXACT
and PYTHON_EXACT paths, an owner-only approved acquisition root and a distinct
CONTROLLER path. Sanitize startup variables, loader controls, proxy/credential/
installer config, CA overrides and cache inputs before any native invocation.
Use the existing reviewed bounded process-group supervisor/native confinement;
do not expand fixture-only run_fixture into an arbitrary-command interface.
No route, production CA or live installer request is allowed in this stage.

After all those separate approvals, the intended unseeded/local-only argv is:

```sh
# NOT EXECUTED. CWD is the approved owner-only acquisition root.
# REPO, UV_EXACT, PYTHON_EXACT and CONTROLLER are verified absolute paths.
"$UV_EXACT" --offline --no-config --no-python-downloads --no-cache \
  venv --no-project --python "$PYTHON_EXACT" "$CONTROLLER"
"$UV_EXACT" --offline --no-config --no-python-downloads --no-cache \
  pip install --python "$CONTROLLER/bin/python" --no-index --no-deps \
  --only-binary=:all: --require-hashes \
  --requirements "$REPO/installer_guard/controller-requirements.txt"
```

`controller-requirements.txt` contains only three reviewed relative local wheel
filenames with hashes. Its paths resolve from that approved CWD's
`controller-wheels/` directory, exactly as `local_files` maps the original URLs
to retained files. Never resolve an index, dependencies, extras or source builds,
seed pip or permit managed Python downloads. Validate actual client flags/support
and exits during later native qualification; this implementation has not invoked
uv. Controller local-file receipts/RECORD evidence are distinct from the model
installer's mandatory original-HTTPS PEP610 receipts; never rewrite one into the
other or claim one shared download/installation transaction.

## Runtime import and evidence validation

Future controller startup uses `-I -S -B`, a sterile environment and a reviewed
fixed import map. Isolated mode ignores Python startup environment variables;
no effective controller hash-seed claim is made. The public capture workers'
separate `-P -s -B -u` effective-seed contract is unchanged.

Do not process site, user-site, .pth, sitecustomize or usercustomize. Explicitly
map only verified base stdlib/native-stdlib roots, verified controller
site-packages and the reviewed tools. Fixture discovery additionally names
only this reviewed installer_guard and tests directory. Exclude CWD, target/model
site-packages, system-site and arbitrary environment roots. On CPython 3.11,
`-S` can leave sys.prefix at the base: do not infer the correct controller site
from it. Validate pyvenv.cfg's no-system-site policy and pass the already reviewed
absolute import map explicitly. The declarative role names are not executable
path placeholders or permission to derive paths from untrusted JSON.

Before native qualification succeeds, measure the actual resolved interpreter
hash/full build/GIL/platform; validate every module/extension origin and installed
version; check native ABI/library origins, package inventory, RECORD and genuine
local-file receipts. Deny cp314, target/system fallback, extra packages, import
injection, startup hooks or missing provenance. Current system 3.14/cryptography
fixtures provide development evidence only and do not qualify the controller.

## Coverage and deadline semantics

The candidate preserves all 136 original test method identities and adds exactly
7 CA and 2 deadline guard methods: 145 total, comprising 97 stdlib-compatible and
48 crypto/stage cases. The later qualified 3.11 controller must actually execute
all 145 parent methods with zero skips; the previous 41 incompatible CA/stage cases
cannot become N/A or a syntax-as-pass claim. Three existing namespace methods
still deliberately use the existing system 3.14 toy child. Per-interpreter results
belong in completion evidence, not inferred from this target inventory.

Earlier results, all from private versions of this code:

| Version | System Python 3.14.4 | Pinned Python 3.11.18 |
|---|---|---|
| 136 tests | 136 passed | 95 passed, 41 could not run |
| 145 tests | 145 passed | 97 passed, 48 could not run |

The tests that could not run need `cryptography`, which was not installed for the
pinned Python. These results do not cover this public copy, which was edited later.

The original cleanup observation raced the expiry task's cooperative close.
Only the test is changed: module-local clock/asyncio proxies, a positive-sleep
Event barrier, unchanged .05s budget, release at the exact deadline, then await
the original expiry task before observing pathname/listener/tasks/closed state.
Zero-delay cleanup yields still use real asyncio.sleep(0). The 1s wait is a test
deadlock sentinel, not a production budget. No manual close/cancel before the
successful assertions. Independent guards deny admission at/after deadline while
closed=False and independently deny parent connect/debit after expiry without
counter increments; failure stays terminal. Relay production code is unchanged.

## Source/inventory binding and failure handling

The current 43-row inventory is `inventories/wheel-inventory.json`. It lists
3,626,661,706 compressed bytes. In this file, only the source commit and two
`size_source` notes were changed for this public copy; every package, version, URL,
hash and size is unchanged. retention.SOURCE, the raw-byte seal and the owning test
change together with it. The older inventory had one `size_source` note reworded, so
it is not byte-identical to the original record; it stays inactive and must be
rejected. There is no dynamic Git HEAD lookup.

Private paths, the source commit, some comments and labels, and a few test inputs
and assertions were also changed elsewhere for this public copy.

The seals cover exact bytes, including line endings. `.gitattributes` stops Git
from converting them. No retention logic or transfer budgets are changed.

Any missing body, signature/authority/corpus, failed test, native import,
unexpected skip, receipt mismatch or cleanup leak stops qualification and
preserves quarantine/incomplete evidence. Withhold new approvals instead of
falling back to older uv, ambient trust/system libraries or another Python build.
Keep parent deadlines, the fixture scope (one CPU, 256 MiB, 32 tasks, 55 s) and
process cleanup unchanged. The 55 s limit is set by the test command above, not by
the code. Production preparation and Stage A need their own explicit reviewed
budgets/permissions. Stages B and C, installation of the 43 model wheels, cloud
resources, pretrained CUDA runs, captures, export and human golden approval remain
separate gates.

## Contributing

See the [contribution and Git standards](CONTRIBUTING.md).

## License

Project licensing has not been finalized. No license grant is declared at this stage.
