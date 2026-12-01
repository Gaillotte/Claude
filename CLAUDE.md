# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this project is

**AI Transit Pipeline** — a Bash-based security gateway that scans AI-generated Git repositories through 6 security layers before allowing them into an enterprise environment. The pipeline either produces an approved ZIP archive (PASS) or quarantines the repo (FAIL).

## Running the pipeline

```bash
# Native (all tools must be installed — see INSTALL.md)
./ai_transit.sh https://github.com/org/repo [branch]
./ai_transit.sh /local/path/to/repo

# Common flags
./ai_transit.sh --quiet https://github.com/org/repo          # CI mode — verdict only
./ai_transit.sh --verbose https://github.com/org/repo        # full debug output
./ai_transit.sh --min-severity medium https://github.com/org/repo  # lower threshold
./ai_transit.sh --since abc1234 https://github.com/org/repo        # diff mode (changed files only)
./ai_transit.sh --report-only https://github.com/org/repo          # never block (observe)
./ai_transit.sh --no-zip --no-excel https://github.com/org/repo    # reports only, no archive
OFFLINE_CACHE=/opt/ai-transit/offline-cache \
  ./ai_transit.sh --offline /local/path/to/repo                    # air-gapped

# Python engine: the same behaviour as the shell, calling the same tools (docs/python_port_thin_plan.md)
TRANSIT_ENGINE=python ./ai_transit.sh https://github.com/org/repo  # scan with scan_pipeline.py instead of the shell engine
TRANSIT_ENGINE=python bash scan_pipeline.sh /path/to/fetched/repo
python3 -I scan_pipeline.py /path/to/fetched/repo [report_dir] [name]   # the same, without the launcher

# Private GitHub repos
GITHUB_TOKEN=ghp_... ./ai_transit.sh https://github.com/org/private-repo

# Docker (no local tool installation needed)
./docker-run.sh --build                              # build image once
./docker-run.sh https://github.com/org/repo [branch]

# Scan pipeline only (already-fetched directory). The report directory and a name are optional:
# with them the reports are <report_dir>/report_scan_<name>.json and .html
WORK_DIR=/opt/ai-transit bash scan_pipeline.sh /path/to/fetched/repo
WORK_DIR=/opt/ai-transit bash scan_pipeline.sh /path/to/repo /path/to/reports nightly
```

Output: PASS → ZIP in `./Good/` · FAIL → quarantine in `$WORK_DIR/quarantine/` + JSON + HTML reports in `$WORK_DIR/reports/`. `scan_pipeline.sh` itself exits 1 unless the verdict is PASS (`ai_transit.sh` reads the verdict from a sidecar file and tolerates that).

## Key environment variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `WORK_DIR` | `/opt/ai-transit` | Root for fetch/, quarantine/, reports/, logs/ |
| `OUTPUT_DIR` | `<script_dir>/Good` | Destination for approved ZIPs |
| `GITHUB_TOKEN` | _(unset)_ | Authenticated clone for private GitHub repos |
| `MAX_SIZE_MB` | `500` | Repository size limit in MB |
| `MIN_SEVERITY` | `high` | Minimum severity to FAIL (`low\|medium\|high\|critical`) |
| `VERBOSITY` | `normal` | Log verbosity (`quiet\|normal\|verbose`) |
| `TRANSIT_ENGINE` | `bash` | `bash` runs the shell engine, `python` runs `scan_pipeline.py` (same behaviour, same reports); any other value exits 1. Read by `scan_pipeline.sh` before anything else |
| `SINCE_COMMIT` | _(unset)_ | Diff mode: only scan files changed since this commit SHA |
| `OFFLINE` | `true` (forced) | `scan_pipeline.sh` has no online mode: no scanner attempts a network call, and `OFFLINE=false` is ignored with a warning. `ai_transit.sh --offline` only governs fetching |
| `RUN_SCA`, `RUN_SCANCODE` | `false`, `false` | Layer 3 (dependency CVEs) and layer 6 (ScanCode) are off by default; `true` turns each back on. A disabled layer is recorded as `skipped:disabled` in the coverage block |
| `OFFLINE_CACHE` | `$WORK_DIR/offline-cache` | Staged Semgrep rules, trivy DB, ClamAV signatures |
| `JAR_MAX_ENTRIES`, `JAR_READ_BUDGET_MB`, `JAR_VIEW_MB`, `JAR_MAX_UNCOMPRESSED_MB`, `JAR_TIME_BUDGET_S` | `50000`, `64`, `32`, `1024`, `90` | Limits of the Java archive scanner; each one reached is reported (see "Java archives") |
| `OFFICE_MAX_ENTRIES`, `OFFICE_READ_BUDGET_MB`, `OFFICE_TIME_BUDGET_S` | `20000`, `256`, `90` | Limits of the office-document scanner; each one reached is reported (see "Office documents") |
| `NATIVE_TIME_BUDGET_S`, `NATIVE_MAX_FINDINGS` | `120`, `200` | Native-executable sweep: seconds for the whole run (reaching it is a FAIL, see "Native executables by content"), and findings listed one by one before one summary finding |

## Allowlist and exclusions

- **`.transitignore`** (repo root): gitignore-style patterns; matched files are excluded from all scans.
- **`.transit-allow.json`** (repo root): JSON array of `{rule, path, reason}` entries that downgrade a matching FAIL to WARN. Example:
  ```json
  [{"rule": "CWE-798", "path": "tests/fixtures/dummy_key.py", "reason": "test fixture only"}]
  ```

Exclusions leave a trace. A `.transitignore` that yields at least one pattern (CRLF lines and a last line without a newline are read) adds one WARN `transitignore:exclusions_applied(<n> pattern(s))`; if its patterns leave **nothing** to scan in a repository that has files, the run FAILs `engine:nothing_scanned` (not downgraded by `--min-severity`, not allowlistable; layers 4 and 5 become `skipped:nothing scanned (every file excluded)`). No file is skipped by name: the fetcher's root `.manifest_sha256.txt` is scanned like any file and stays out of the ZIP, a nested one is scanned and ships.

## Regenerating documentation artefacts

```bash
# Installation guide PDF (from INSTALL.md)
python3 build_install_pdf.py

# Air-gapped operating procedure PDF (from OFFLINE_RUNBOOK.md)
python3 build_install_pdf.py OFFLINE_RUNBOOK.md AI_Transit_Pipeline_OFFLINE_RUNBOOK.pdf

# French slides PDF
python3 build_pdf.py

# English slides PDF  (45 pages, 16 tool slides + a 2-page summary table)
python3 build_pdf_en.py

# File-type deck: one slide per scanner family (every extension that shares a handler
# shares a slide) plus one on unknown extensions. --check compares it with classify_file()
python3 build_pdf_filetypes.py
python3 build_pdf_filetypes.py --check

# French Word doc
python3 build_doc.py

# English Word doc
python3 build_doc_en.py

# Top 40 file extensions for Claude Code projects (ranking is computed from top40_extensions_data.json;
# the "Pipeline today" column is read from build_pdf_filetypes.FAMILIES)
python3 build_pdf_top_extensions.py
```

All PDF builders use **ReportLab**; Word docs use **python-docx**. Install with:
```bash
pip install reportlab python-docx openpyxl
```

## Architecture

```
ai_transit.sh          ← orchestrator: flag parsing, phase 1 → fetch, phase 2 → scan
  fetch_repo.sh        ← clones GitHub repo (github.com whitelist, 500 MB limit)
                          writes FETCH_DIR to .fetch_result; diff mode → .diff_files
  scan_pipeline.sh     ← 6-layer scanner; emits PASS or FAIL on stdout last line
  scan_pipeline.py     ← the same scanner in Python (about 3,200 lines with transit/core.py, scan_*.py, layers.py); same
                          functions, messages and tool calls; chosen with TRANSIT_ENGINE=python

generate_excel_report.py  ← report_<ts>.json → .xlsx (Summary / Files / Findings tabs)
selfcheck.py              ← self-check integrity report → PDF/JSON report (7 checks)
transit/                  ← the Python helpers scan_pipeline.sh runs by path (native-executable sweep, office, jar, PDF, manifest
                          readers, the JSON report writer, the ScanCode and gitleaks result readers), plus the Python engine's
                          core.py, scan_lang.py, scan_build.py, scan_docs.py and layers.py (docs/python_port_thin_plan.md).
                          Standard library only; the integrity manifest, the Dockerfile and the offline bundle
                          all carry it
docker-run.sh             ← Docker wrapper; auto-builds; forwards env vars to container
Dockerfile                ← multi-stage image (builder: Go/gitleaks; runtime: 16 tools)
```

## Python engine

`scan_pipeline.py` is the shell engine in Python: the same functions in the same order with the same names and
messages, calling the same external tools (grep, find, sha256sum and every scanner) with argument lists and never a
shell. It is not a redesign: `docs/python_port_thin_plan.md` records why (the owner asked for the shell's behaviour with
as little Python as possible) and `docs/engine_contract.md` plus the 26 golden reports in `tests/conformance/golden` are
the definition of "the same". Layout: `scan_pipeline.py` (arguments, allowlist, diff mode, file listing, classify_file,
reports, sidecars), `transit/core.py` (state, console, record_*, the grep helpers, the tool runner),
`transit/scan_lang.py`, `scan_build.py`, `scan_docs.py` (the `scan_*` functions) and `transit/layers.py` (layers 1 to 3
and 6). The helper programs in `transit/` are unchanged and run as programs by both engines.

**Every program the engine starts goes through `core._spawn`**: an argument list, never a string and never a shell (it raises `TypeError`
otherwise). The rule for an OS command injection (`CWE-78`) is a text match on the call and cannot tell a list from a shell, so the
guarantee is stated once, in that function, instead of being left to each call site. Layer F checks that `core.py` has no other way to
start a program (one call to the class, inside `_spawn`; `scan_docs.py` has none), that no engine source asks for a shell, and that `_spawn` refuses a string and
`shell=True`. A new call site uses `_spawn`; the two modules that start programs, `core.py` and `scan_docs.py`, have no other way to do it.

```bash
python3 tests/conformance/conformance.py check --engine python    # all 26 golden cases, ~25 s
python3 tests/conformance/family_diff.py 'tests/fixtures/rules/*.mk'   # per-file status and rule ids, bash against Python
TRANSIT_ENGINE=python ./tests/run_tests.sh                        # the whole suite against the Python engine
```

**A rule change lands in both engines** (the shell and `scan_pipeline.py`); `conformance.py check --engine python` and
`family_diff.py` fail if they disagree. Known, deliberate differences from the shell: a missing `grep`, `find` or
`sha256sum` aborts the run (the shell would read every rule as "no match"); tool output the shell leaves on the console
is not printed raw; the pip-audit, safety and npm audit branches of layer 3 are not ported (they cannot run while
`OFFLINE` is forced). Under `TRANSIT_ENGINE=python` two Layer H checks differ by design (they run the shell launcher
without `transit/` next to it; the engine switch runs first).

## scan_pipeline.sh internals

All 6 layers run in sequence inside a single process. Verdict accumulates in `GLOBAL_VERDICT` (starts `PASS`, irreversibly flips to `FAIL`).

| Layer | Function region | Tools |
|-------|----------------|-------|
| L1 | `~line 75–360` | gitleaks, detect-secrets, ClamAV, YARA |
| L2 | `~line 361–420` | Semgrep (p/owasp-top-ten, p/cwe-top-25, p/security-audit, p/secrets) — single run |
| L3 | `~line 421–550` | trivy, pip-audit, safety, npm audit — off by default (`RUN_SCA=true`) |
| L4 | `~line 551–985` | grep built-ins (CWE-798/22/918/327/338, OWASP-A09), plus known credential formats (18 providers); and, once per scan after the per-file loop, `scan_native_sweep()` (executables hidden in any file, see "Native executables by content") |
| L5 | `scan_by_type()` | Bandit (py), ShellCheck (sh), cppcheck (c/cpp), hadolint (Dockerfile), checkov (tf/yaml), Semgrep per-lang, **scan_rust** (rs), **scan_kotlin** (kt, and kts other than `*.gradle.kts`), **scan_csharp** (cs), **scan_pdf** (pdf — stream decoding + anchored name rules), **scan_makefile** (mk/mak/Makefile), **scan_html** (html/htm/xhtml), **scan_cmake** (cmake/CMakeLists.txt), **scan_xml** (xml/pom + Maven/Ant build rules), **scan_bat** (bat/cmd), **scan_powershell** (ps1/psm1/psd1/pssc/psrc), **scan_powershell_xml** (ps1xml/psc1/cdxml), **scan_setup_py** (setup.py, conanfile.py), **scan_gradle** (*.gradle, *.gradle.kts, gradle.properties, gradle-wrapper.properties), **scan_jar** (jar/war/ear/aar — structure, constant pools, wrapper shape), **scan_office** (docx/xlsx/pptx and macro/template variants, doc/xls/ppt, odt/ods/odp and flat/template variants, rtf — macros, DDE, remote relationships, embedded objects), **scan_package_json** (package.json, composer.json), **scan_requirements** (requirements*.txt) |
| L6 | `scan_scancode()` | ScanCode Toolkit — licence (risky: GPL/AGPL/LGPL/SSPL/BUSL → WARN), CVE HIGH/CRITICAL → FAIL — off by default (`RUN_SCANCODE=true`) |

**Verdict helpers:**
- `record_pass file` / `record_warn file msg` / `record_fail file msg`
- `record_fail` checks `.transit-allow.json` (ALLOW_MAP) → downgrades to WARN if matched
- `record_fail` checks `SEV_THRESHOLD` → downgrades to WARN if severity below `MIN_SEVERITY`
- `FILE_STATUS[path]` → `PASS | WARN | FAIL`; `FINDINGS[path]` accumulates FAIL messages

**Bandit** is read the way real bandit prints: `Severity: Medium` or `High` in any case, the test id from the `Issue: [B602:…]` line above it (the older `Test ID` form is still read). The check used to look for upper-case `MEDIUM|HIGH` and a `Test ID` line that bandit never prints, so it never fired with the real tool; the fix newly fails about 4 of 100 real standard-library Python files (calibration, 2026-11-14). Pinned by Layer L for both engines. The cppcheck and checkov results are read through here-strings too, not `echo | grep -q`: under `pipefail` `grep -q` exits at the first match, `echo` dies of SIGPIPE on a large output, and the match read as none (a fail-open); a cppcheck message ending right after `error:` no longer aborts the scan (the extraction ends in `|| true`). Layer L pins both for both engines.

**Diff mode** (`--since COMMIT`): `fetch_repo.sh` writes changed file paths to `.diff_files`; `scan_by_type()` skips files not in that set.

**Output:** `generate_report_json` + `generate_report_html` → JSON/HTML in `$WORK_DIR/reports/`; then `echo "$GLOBAL_VERDICT"`.

## Air-gapped operation

`scan_pipeline.sh` has no online mode because several scanners fetch at **scan** time
(semgrep pulls rulesets, trivy downloads a CVE database, pip-audit/safety/npm audit
query advisory services, ScanCode's `--vulnerability` queries VulnerableCode). Allowed
online on an isolated host, those calls block on timeouts and return nothing, so L2 and
L3 quietly contribute no findings while the report still shows them as having run — a
PASS that means very little. `OFFLINE` was opt-in (`--offline`); it is now always true.

Two separate bundles, with different lifetimes: `prepare_offline_install.sh` stages
the **software** (apt packages, Python wheels, binaries, scripts — rebuild only when a
tool version changes), and `prepare_offline_cache.sh` stages the **data** the scanners
read (rules, CVE database, signatures — perishable, rebuild weekly). INSTALL.md §2 is the
end-to-end walkthrough (blank machine → install → offline-enable each tool →
disconnect and verify); §12 covers disconnected installation, §11 disconnected
scanning. `verify_offline_install.sh` is the final acceptance step: it checks each
tool individually before running the pipeline, because a tool that cannot work
offline yields an empty result that looks exactly like a clean one.

The scan points each tool at staged data (`prepare_offline_cache.sh` builds it),
passes update-suppressing flags, and records an explicit `OFFLINE:` warning for any
layer that could not run. pip-audit, safety, npm audit and ScanCode's CVE lookup have
no offline mode at all; the staged trivy database is the only offline CVE coverage.
Full per-tool reference: INSTALL.md §11. Step-by-step operating procedure,
including the acceptance gate: OFFLINE_RUNBOOK.md.

The JSON report carries a `coverage` block naming, per layer, whether it ran, plus
`coverage_complete` and `coverage_gaps`. A verdict alone cannot distinguish "clean"
from "nothing was examined" — automated consumers should gate on coverage, not on
the verdict. Layers 3 and 6 are off by default and appear there as `skipped:disabled`,
so `coverage_complete` is false until `RUN_SCA` / `RUN_SCANCODE` are set.

Other report fields: `decision` (`APPROVED` for a PASS, else `REJECTED`) with
`status_color` / `status_background`, `scan_name`, and `source` (`directory`, `sha256`).
`findings` is a **list of records**, one per FAIL (`tool`, `category`, `severity`, `rule_id`,
`rule_name`, `file`, `line`, `lines`, `line_count`, `message`, `references`), written as JSON lines while the scan
runs (`_emit_finding`) and folded in at the end; the per-file dictionary `findings` used to
be is now `findings_by_file`. A finding about the whole directory (gitleaks, ClamAV) has
`file` `.`.

## Lines of a finding

A finding of a built-in grep rule (messages `CWE-*`, `OWASP-*`, `CVE-*`, `make:*`) says **where**, not only which file and
which rule: `line` (the first matching line), `lines` (every matching line, at most ten) and `line_count` (how many lines
match in all; larger than `len(lines)` only when the list is cut). The message text is **not** changed, because the
allowlist reads its first two colon tokens and the severity reads its `:LEVEL:` markers: the lines live in the structured
fields, in the **Lines** column of the HTML report, in the **Line** column of the Excel Findings tab and in the launcher's
`Where (file:line)` summary. A tool that names its own line (Semgrep, gitleaks) keeps it (`lines` is `[N]`).

How it works, in both engines (`scan_pipeline.sh`, and `transit/core.py` for the Python engine):

- `grep_check`, `grep_check_i`, `grep_check_excl`, `grep_flat`, the known-credential rule and the private-key rule
  **remember** what they matched: the file, and per match the mode, the pattern and the exclusion (`_lm_add`). A rule made of
  several whole-file tests (`decodes AND executes`, the PowerShell compositions) leaves one entry per test that matched, and its
  finding lists the lines of all of them; a test that does not match forgets them all, so **an alternative inside such a rule
  is one helper call with `(A)|(B)`, never `A || B`** (a failing first alternative would wipe the test before it). Nothing is searched twice unless a FAIL is
  recorded; then `_lm_resolve` searches the file once more for each entry with the same pattern and options and `-n`. Python only
  numbers lines: **every regular expression is still evaluated by `grep`**.
- The state is read only by the FAIL recorded right after the helpers, only for the file they searched, and only for the
  four message families above. `record_pass`, `record_warn`, `_emit_finding`, `classify_file`, `scan_universal_patterns`
  and `_pdf_has` clear it and a helper call that does not match clears it. **Every helper call that matches is followed by a
  `record_*`** (checked for all call sites; the two exceptions are explained in `docs/engine_contract.md` §5.4): a rule
  that matches and then records nothing, or records a FAIL by other means, can leave a stale match.
- A line is only ever taken from where a tool puts it: `semgrep[ruleset]:rule:lineN:SEV:text` and `gitleaks:rule:lineN`.
  A `:lineN` inside the text of any other message (a jar entry named `x:line7.txt`) is repository text and is not a line.
- Modes: plain and `-i` (`-n` numbers); with an exclusion (the lines of the pattern minus the lines of the exclusion, a merge of two
  ascending lists); the folded `-z` search (the byte offset of each match, counted in newlines, so a declaration split over two
  lines is reported on the line it starts); a known credential (the exclusion list is applied to the matched token, not to the
  line; a line holding several tokens is listed once); the private key (the header whose own five-line window holds the
  60-character body, from one pass over the file, first 200 headers).
- **Everything is a stream.** No file, no list of matching lines and no output of grep is held in a variable, an array or a
  Python list: a file of 12 million matching lines costs about 10 MB (it cost 1.3 GB in the Python engine, and the private-key
  search re-read the file once per header: 58 s on a 25 MB file, now one pass).
- **Numbering is bounded; at a bound the finding keeps its file and has no line.** The folded `-z` search runs under `timeout`
  for `LM_Z_TIMEOUT_S` seconds (default 5): `grep -zbo` cannot use grep's DFA and is quadratic on `[^>]*` over unclosed openers
  (30,000 `<!ENTITY ` took 21 s to number, the matcher 2 ms). The private-key rule holds at most 8 MB of the lines around its
  headers. The known-credential batches of the Python engine are cut at 1 MB as well as at 4096 tokens.
- **A file that holds a NUL byte is binary to grep**, and the plain helpers (`grep -q`, no `-a`) read each NUL as the end of a line.
  A finding made by a plain match on such a file has **no line**: numbering it would list a line the rule did not match. The
  modes that read text (`-a`, `-z`) are not affected.

**Null is the right answer, not a gap, wherever the rule did not search the file itself**: the comment-stripped copy
in `scan_xml` (pom.xml, build.xml, the XML credential rule), `scan_bat`, `scan_makefile`'s joined view, the facts
parsed from `package.json` and `composer.json`, PDF streams, and every container (jar, office, archive). A line number there
would point at the wrong place. Making those views line-preserving, and taking lines from Bandit, ShellCheck and
cppcheck, is future work (a view that keeps its newlines can change what a line-based rule matches, so each needs its own
calibration). Bounded: at most ten lines are listed whatever the file, so the cost of a finding is one more `grep`.

**Adding a rule that uses a helper needs nothing more.** A rule that does not go through a helper (an `awk`, a Python fact,
a view) gets `line` null, which is correct; clear the state (`LM_FILE=""`) if it follows a helper that matched.
Tests: Layer M of `tests/run_tests.sh` (both engines, mutation-tested: same-file guard, exclusion,
token exclusion, the cap, the folded offset), the schema invariants in `check_schema.py`, `family_diff.py` (it compares
the lines too) and the golden reports.

## WARN vs FAIL semantics

- **FAIL** → pipeline blocks; repo quarantined; no ZIP produced.
- **WARN** → logged, pipeline continues; ZIP produced; findings appear in reports. WARNs are degraded-mode signals (missing optional tool, risky licence, severity below threshold, allowlisted finding).

## PDF scanning

A PDF is a container, not a flat document: the format can auto-run JavaScript on
open (`/OpenAction`, `/AA`), start an external program (`/Launch`), and carry an
embedded executable (`/EmbeddedFile`). `scan_pdf()` treats it accordingly —
**FAIL** on active content, **WARN** on content it cannot inspect, PASS on an
ordinary document. Two format properties make this harder than a grep:

- **Encoding.** From PDF 1.5 an object dictionary may live inside an `/ObjStm`,
  so none of those names need appear in the plaintext. `_pdf_searchable()`
  decodes the declared filter chain of every stream — `FlateDecode`,
  `LZWDecode`, `ASCIIHexDecode`, `ASCII85Decode`, `RunLengthDecode`, all
  stdlib-only, with a 64 MB decompression-bomb ceiling. Chains are real:
  ReportLab writes `/Filter [ /ASCII85Decode /FlateDecode ]`. A stream behind a
  filter it cannot decode is WARNed about **by name** — "not inspected" must
  never read as "clean". Image filters (`DCTDecode`, `JPXDecode`,
  `CCITTFaxDecode`, `JBIG2Decode`) are excluded: they carry pixels, never
  dictionaries, so warning about them would fire on every PDF with a photo.
- **Name escaping.** `/J#61vaScript` and `/JavaScript` are the same name to a
  reader, so escapes are decoded before matching. An escape is reported as
  obfuscation only where it decodes to a dangerous name; a bare `#xx` inside a
  compressed stream is binary noise, and matching it flagged this project's own
  PDFs.

### Two views, and why both are needed

`_pdf_searchable()` emits **two** renderings, and each rule reads exactly one:

| View | Contents | Rules |
|------|----------|-------|
| `$names` | string literals blanked | key rules (`/JavaScript`, `/OpenAction`, …) |
| `$searchable` | everything, plus markers | payload rules (shellcode, exploit APIs, embedded PE) |

The split is not cosmetic. This guide contains the prose "Python/JavaScript
dependency CVE", which a content stream renders as
`(Python/JavaScript dependency CVE) Tj` — so a key rule reading the full view
fails the guide against its own scanner. Anchoring cannot fix it: requiring a
non-name byte before the slash would also reject `/S/JavaScript`, which is valid
PDF because names self-delimit. Only string context distinguishes them. The
payload rules need the opposite view, since the script lives inside `/JS ( … )`.

Blanking string literals is itself attackable, so it is bounded: a `(` that does
not close within `MAX_STRING` is treated as data, and raw stream bodies are
blanked before string tracking. Otherwise one stray `0x28` in an image stream
opens a string that never closes and swallows every dictionary after it.
`pdf_paren_swallow_js.pdf` pins this down.

**Anchoring is still load-bearing.** TrueType subsetting produces font tags like
`/AAAAAA+DejaVuSans`, which an unanchored `/AA` rule reads as an
AdditionalActions key — that false positive blocks this project's own INSTALL
guide. Every short name is matched only where the next byte cannot continue a
PDF name. `tests/fixtures/rules/benign_doc.pdf` embeds a subset font to guard
this; regenerate fixtures with `python3 tests/fixtures/make_pdf_fixtures.py`.

**Acceptance test:** this project ships five PDFs, and they are the realistic
negative set. After any change to `scan_pdf()`, scan a directory containing them
and confirm `PASS` with no findings.

**Remaining gap:** an encrypted PDF (`/Encrypt`, or a `/Crypt` stream filter) is
WARNed about but not decrypted, so its streams go uninspected.

## CMake scanning

`scan_cmake()` handles `.cmake` by extension and `CMakeLists.txt` by basename.
The basename branch is essential: `CMakeLists.txt` ends in `.txt`, so without it
the file is routed to the plain-text scanner and gets no CMake analysis at all.

Two things make CMake worth its own scanner:

- **`file(DOWNLOAD …)` and `execute_process(…)` run at *configure* time.**
  `cmake .` is enough to fire them; there is no build step to decline. Same
  hazard as a Makefile's `$(shell …)`, one stage earlier.
- **`set(NAME "value")` is a function call, not an assignment**, so the
  universal CWE-798 rule — which expects `key = "value"` — cannot see a
  credential in a CMake file at all.

**FAIL:** credential in `set()` · download over plaintext `http://` ·
`TLS_VERIFY OFF` · download piped into a shell · hardening removed
(`-fno-stack-protector`, `_FORTIFY_SOURCE=0`, `execstack`) · `file(WRITE …)`
into `/etc`, `~/.ssh` or cron.
**WARN:** a build step that fetches · `COMMAND sh -c` · `install(CODE|SCRIPT)` ·
`GIT_TAG` on a moving branch.

Rates are measured against **1116 real CMake files** (the CMake 3.28 module tree
plus installed projects). Calibration changed two rules:

- `execute_process` appears in **106 of 1116**, so it cannot be a finding by
  itself — only one running a downloader or a shell is.
- **`URL` is overloaded.** `set_package_properties(… URL "http://xmlsoft.org/")`
  is a project homepage, not something fetched, and a rule that could not tell
  the difference failed two of CMake's own modules. The download rule therefore
  requires either `file(DOWNLOAD …)` or a URL ending in an archive extension.

The credential rule excludes a value that is a variable reference or starts with
a backslash, because real CMake contains both
`set(DROP_SITE_PASSWORD "${CTEST_DROP_SITE_PASSWORD}")` and
`set(CMAKE_SHARED_LIBRARY_RPATH_ORIGIN_TOKEN "\$ORIGIN")` — the second being a
name that merely contains `TOKEN`.

**Result: 1 of 1116 fails**, and that one is a plaintext archive URL inside
CMake's own `ExternalProject` documentation. `tests/fixtures/rules/safe.cmake`
carries the near-miss of every rule above.

## HTML scanning

`scan_html()` handles `.html`, `.htm` and `.xhtml`. Inline `<script>` is
entirely ordinary, so the rules cannot target script itself — they target
constructs with no innocent explanation.

**Which those are was decided by measurement, not intuition.** Every rule was
counted against 388 real HTML files taken off this host (Go tool bundles,
Playwright reports, gcloud and Python package docs), and the count appears in a
comment beside each rule. Two results changed the design:

- A bare `unescape(` appeared only as `unescape(encodeURIComponent(x))`, the
  standard UTF-8-to-byte-string idiom in most bundled JS. The rule therefore
  requires a percent-encoded blob — `unescape('%u9090…')`.
- `innerHTML` appeared in 8 of 388. A genuine XSS sink, far too common to
  block, so it warns.

**FAIL** (each 0 of 388 unless noted): `eval(` *(2 of 388 — the bundled Go
trace viewer genuinely calls eval; vendoring it needs a `.transit-allow.json`
entry rather than a weaker rule)* · percent-encoded payload in `unescape()` ·
`document.write()` fed from a decoder · `<script src="http://">` · hidden
iframe (`display:none`, `visibility:hidden`, zero width/height) ·
`<base href="http://">` · `<form action="http://">` · credential in a
`name`/`value` attribute pair · credential in a `<meta content>` · cookie read
wired to a network sink.

**WARN:** `innerHTML`/`outerHTML`/`insertAdjacentHTML` · `new Function(` ·
bare `atob(` · protocol-relative `<script src="//…">` · external meta refresh ·
`javascript:` URI.

Two rules need their shape explained:

- **Credentials.** The universal CWE-798 rule expects `key = "value"`; HTML
  splits the name and the value across two attributes, so
  `<input name="api_key" value="sk_live_…">` is invisible to it. Hence the
  attribute and `<meta>` rules here.
- **Cookie exfiltration** is matched in *both* orders, because
  `new Image().src = '…' + document.cookie` puts the sink first, and is bounded
  to one statement by `[^;]` so a page that reads a cookie somewhere and calls
  `fetch()` elsewhere does not match.

Generated HTML is the main false-positive risk and most of it is already out of
scope: `DEFAULT_EXCLUDE_DIRS` prunes `dist/`, `build/`, `coverage/` and
`node_modules/` first. `tests/fixtures/rules/safe.html` is the negative guard
and deliberately carries the near-miss of almost every rule above.

## Makefile scanning

`scan_makefile()` handles `.mk`, `.mak`, `.make` by extension and
`Makefile*` / `makefile*` / `GNUmakefile*` by basename — the basename branch is
required because `Makefile` contains no dot, so `${f##*.}` yields the whole path
and the extension branch cannot route it.

Recipe lines are shell, so what `scan_shell` covers applies here too. Two things
make a Makefile a worse problem than a shell script:

- **`$(shell …)` runs at parse time**, before any target. `make -n`, or `make`
  with a mistyped target, is enough to fire it — a hostile Makefile does not
  need to be built to act. The rule names the fetching commands rather than
  matching `$(shell …)` generally, because `$(shell git rev-parse)` is ordinary.
- **Assignments are unquoted**, so `PASSWORD = hunter2` is invisible to the
  universal CWE-798 rule, which requires a quote after the `=`. Hence the
  credential rule repeated in `scan_makefile`, via `grep_check_i` because
  Makefile variables are upper-case by convention.

**FAIL:** download piped into a shell · parse-time fetch · base64-decoded
payload executed · reverse shell · hardcoded credential · TLS verification
disabled · setuid/setgid bit · cron/`authorized_keys` persistence · `rm -rf` of
`/` or `$HOME`.
**WARN:** `sudo` in a recipe · `chmod 777` · plaintext `http://` download ·
clone-and-build from a remote.

**False positives are the whole difficulty here** — the dangerous commands look
almost identical to the ordinary ones. `rm -rf $(BUILD)` in a clean target and
`curl -o file url` in a fetch target are the most common rules in any Makefile,
so the destructive-delete rule matches only when the target is exactly `/`, `~`
or `$HOME`, and the download rule requires the pipe into a shell.
`tests/fixtures/rules/safe.mk` guards that distinction.

**Validation:** 88 real Makefiles taken off a Debian host (dpkg, java, vim,
postgresql build fragments) produce **zero findings of any kind**. Re-run that
check after changing these rules:

```bash
find / \( -name 'Makefile' -o -name '*.mk' \) -type f 2>/dev/null \
  | grep -v "$PWD" | while read -r p; do cp "$p" /tmp/realmk/$RANDOM.mk; done
WORK_DIR=/tmp/mkcheck bash scan_pipeline.sh /tmp/realmk --quiet
```

There is deliberately **no rule for a bare `$(eval …)`**: it fired on 7 of those
88 as ordinary metaprogramming, and the dangerous composition
`$(eval $(shell curl …))` is already a FAIL under the parse-time fetch rule.

## PowerShell

Every PowerShell file type is routed, and all of them share one rule set (`_ps_rules`):

| Extension | What it is | Scanner |
|-----------|-----------|---------|
| `.ps1` | script | `scan_powershell` |
| `.psm1` | module | `scan_powershell` |
| `.psd1` | module manifest (a data hashtable) | `scan_powershell` |
| `.pssc` | session configuration | `scan_powershell` |
| `.psrc` | role capability (JEA) | `scan_powershell` |
| `.ps1xml` | type / format data (XML carrying script blocks) | `scan_powershell_xml` |
| `.psc1` | console file (XML) | `scan_powershell_xml` |
| `.cdxml` | CIM cmdlet definition (XML) | `scan_powershell_xml` |
| *(none)* | a `#!…pwsh` or `#!…powershell` first line | `scan_unknown` → `scan_powershell` |

The legacy Monad extensions (`.msh`, `.msh1`, `.msh2`, `.mshxml`) are **not** routed:
PowerShell has not associated them since 1.0 shipped. The XML-based types get the
PowerShell rules *and* the external-entity check from `scan_xml`.

**Extension matching is case-insensitive.** The dispatch used to compare the extension
as written, so `UPPER.PS1` and `UPPER.PY` fell through to `scan_unknown` and **passed**
while `lower.ps1` and `lower.py` failed — renaming a file bypassed its scanner. Windows
users write `.PS1` and `.BAT` as a matter of course. `classify_file` now lower-cases the
extension. This is a general fix, not a PowerShell one; `case_upper.PY` pins it.

**The old scanner was wrong in both directions.** It had three rules. On the 69 real
`.ps1` files on this host (32 distinct) it FAILed 8, **every one a false positive**:
`npm.ps1` and `npx.ps1` (they ship with every Node install and call `Invoke-Expression`
on a command they assemble), pnpm's completion script (same), and Playwright's five
browser installers (download an MSI over https, run `msiexec`). Meanwhile `iex $c`,
`IEX (iwr …)` and `powershell -enc …` all **passed**, because the rules were
case-sensitive — PowerShell is not — and `iex` was only matched before a parenthesis.

The shape that came out of it: a construct that is ordinary on its own (`Invoke-Expression`,
`Start-Process`, a download) is a **WARN**; it becomes a **FAIL** only in a composition with
no innocent reading.

**FAIL** — fetch then execute (`irm … | iex`, `DownloadString` + `iex`, or a shell pipe) ·
`-EncodedCommand` and its abbreviations (`-enc`, `-e`) followed by a base64 blob · decode
then execute (`FromBase64String` with `iex` / `ScriptBlock::Create` / `Assembly::Load` /
`VirtualAlloc`) · a backtick inside the command name (``i`e`x``) · an AMSI bypass · Defender
disabled · persistence (a `CurrentVersion\Run` key, WMI event consumers, the Startup folder) ·
a socket stream fed to a shell · `VirtualAlloc` with `CreateThread` · offensive tooling by
name (`Invoke-Mimikatz`…) · a literal `$Password` or `ConvertTo-SecureString "…" -AsPlainText` ·
a plaintext `http://` download that is then run.
**WARN** — `Invoke-Expression` alone · `Start-Process` / `cmd /c` · an https download that is
then run · execution-policy bypass · hidden window · a Defender exclusion · a scheduled task ·
certificate validation off · creating a local account · a command name built from strings ·
`ScriptsToProcess` in a manifest · a wildcard `VisibleCmdlets` in a role capability.

Several FAIL rules are **whole-file** tests, because the halves sit on different lines and
PowerShell spreads a pipeline across them; `ps_decode_exec.psm1` puts the decode and the
`iex` on separate lines and its assertion goes red if the rule is made line-based.

> **A deliberate relaxation.** `Invoke-Expression` was a FAIL and is now a WARN. In the real
> corpus it occurred in 3 distinct scripts and was benign every time, and PSScriptAnalyzer
> ranks it a warning. The dangerous uses are covered by the FAIL compositions above, but a
> lone `Invoke-Expression $userInput` no longer blocks. `ps_safe_npm_shim.ps1` is modelled on
> `npm.ps1` and pins the decision. Mutation 7 (turn it back into a FAIL) turns that red.

**Result on the 69 real scripts: 8 FAIL → 0 FAIL, 8 WARN** (the same eight files).

**Calibration, honestly.** 32 distinct real scripts is small, and **none** of `.psm1`,
`.psd1`, `.pssc`, `.psrc`, `.ps1xml`, `.psc1` or `.cdxml` exists on this host, so those routes
are tested from fixtures and reasoned from the format, not measured. Comments are not
stripped: a payload inside `#` or `<# #>` is still matched, which errs towards reporting.
`.bat` and `.cmd` are covered by `scan_bat`, below.

## Windows batch (`.bat` and `.cmd`)

`scan_bat()` handles both extensions. Before it, all **116** real batch files on this host
(64 distinct) were recorded PASS: neither extension had a handler.

Three properties of the language shape the scanner, and **all three occur in the real
files**, so none is hypothetical:

- **CRLF line endings — 104 of 116.** A `$` anchor or a character class that does not
  expect the CR quietly stops matching, so the scanner builds a normalised view first and
  strips it. Every batch fixture is CRLF-encoded for the same reason.
- **Comment lines (`REM`, `@REM`, `::`) — 56 of 116.** virtualenv's `activate.bat` carries
  the MIT licence as `REM` lines, and a rule keyed on the bare word `copy` fails **27 of 116**
  real files on the sentence "a copy of this software" alone. A commented-out payload does
  not execute, so comment lines are dropped.
- **Caret line-continuation — 6 of 116.** A trailing `^` continues the command, so
  `certutil ^` / `-urlcache …` is one command; a line-based rule never sees the halves
  together. Continuations are joined first. The same character inside a word
  (`c^e^r^t^u^t^i^l`) is the oldest obfuscation there is, and is its own rule.

Batch is case-insensitive throughout (`CERTUTIL -URLCACHE`), so all matching is `-i`, and
the extension is compared in lower case (`.BAT` works).

**FAIL** — `certutil -urlcache` / `bitsadmin /transfer` · a PowerShell download cradle ·
`powershell -enc <base64>` (any abbreviation) · `certutil -decode` into an executable ·
download-then-execute on one line · carets inside a command name · a literal
`set …PASSWORD=` · a `Run` / `RunOnce` / `Winlogon` / IFEO key, or a file copied into the
Startup folder · UAC, Defender or the firewall turned off · a delete aimed **exactly** at a
drive root or the profile, or a `format` · `curl -k` · a new member of the local
Administrators group.
**WARN** — `net user /add` · `certutil -decode` of anything else · `schtasks /create` ·
`for /f` reading a download · fetch **and** run in one script · a plaintext `http://`
download · `-ExecutionPolicy Bypass` · a hidden PowerShell window · `mshta` / `wscript` /
`rundll32` / `regsvr32` · `wmic process call create` · a remote UNC path · a command
assembled from **adjacent** `%v:~n,1%` extractions.

The distinctions were taken from the real scripts, and four of them are reductions:

| Ordinary (real) | Why it is not reported |
|---|---|
| `call :setvars` — 21 of 116 | a `call` must name something that is not a label |
| `del /q /s %BUILDDIR%\*`, `rd /s /q build`, `RD /S /Q C:\build\out` | the delete target must be **exactly** the root; a bare `del`/`rd` is 13 of 116 |
| `set /p PASSWORD=Password:` | `/p` is a prompt, not a literal |
| `SET "API_KEY=%MY_KEY%"` | a `%reference%` is the correct form |
| `FOR /F … IN ('powershell -command "Get-Date …"')` | the usual way to get a timestamp, so only a fetcher inside `for /f` counts |
| `if "_%EXEC_DIR:~-1%"=="_\" set "EXEC_DIR=%EXEC_DIR:~0,-1%"` (Maven's `mvn.cmd`) | the trailing-backslash trim has two substring extractions **apart**; assembly has them adjacent |

That last row is a bug the real corpus caught: the first version warned on *any* two
substring extractions on a line and fired on `mvn.cmd`. It is now adjacency, with the
Maven line in the safe fixture and a genuine assembly (`bat_substring_cmd.bat`) as the
positive.

> **Calibration is weaker than it looks.** The corpus is npm and corepack shims,
> virtualenv `activate.bat`, Sphinx `make.bat` and Go and Maven wrappers: **no Windows-native
> automation at all.** "0 of 116" shows the rules do not misfire on benign scripts; it says
> almost nothing about recall, which rests on fixtures. Where a construct is ordinary in real
> Windows administration (decoding a certificate, provisioning an account, a scheduled task)
> it is a WARN, and only a composition with no innocent reading is a FAIL.

**Result: 116 real files, 116 PASS, no finding of any kind.** Ten mutations were run against
the rule corpus (no CR stripping, no continuation joining, no comment stripping, case-sensitive
matching, no extension lower-casing, the `call :label` guard, `set /p`, the `%reference%`
guard, the delete anchor, and a loosened caret rule); each turned the right assertion red. The
`%reference%` one **initially turned nothing red**: the fixture's `GIT_TOKEN` is not on the
credential name list, so the rule never reached its value. The fixture now uses `API_KEY`.

**Not handled:** batch can assemble a command from variable substrings at run time, which
no pattern can follow — adjacent extractions are reported instead. `.btm` (Take Command) and
the 4DOS family are not routed.

## setup.py and conanfile.py

`scan_setup_py()` handles `setup.py` and `conanfile.py` **by basename**. `setup.py`
runs on a source `pip install`, and a Conan recipe on `conan install`: both are
install-time code, so everything in them fires before the package is imported by
anything. They route here rather than to `scan_python` because the risk model is
different — `os.system` and `subprocess` are ordinary build tools in a setup script,
and fetching-then-executing is the thing that is not.

The generic Python rules failed **4 of 36** real `setup.py` files, and three of the
four were idioms rather than attacks:

- `exec(fp.read(), version)` — loading a **local** version file into a namespace
  (two files). The generic `exec(` rule cannot tell it from `exec(payload)`.
- `os.system('pip install .')` / `os.system("twine upload dist/*")` — a **literal**
  command, which the "command injection" rule flagged although a literal cannot be
  injected into.

**FAIL** — a download piped into a shell · `exec`/`eval` of a network response ·
decoding a blob **and** executing in one file · a socket handed to a shell, or a
`pty` · writing `authorized_keys`, a crontab or a systemd unit.
**WARN** — overriding `install`/`develop`/`egg_info` · downloading at install time ·
running a program.

The decode and reverse-shell rules each have a **whole-file arm**, because the
pieces sit on different lines (`payload = b64decode(…)` … `exec(payload)`). Both arms
were mutation-tested: delete one and exactly its own assertion goes red.

> **This replaces `scan_python` for these two filenames, and that is a trade-off, not
> a free win.** `bandit` and the generic `eval`/`exec`/`os.system` FAILs no longer run
> on them. The attacks those rules would have caught in a setup script are covered by
> the explicit rules above, and every install-time FAIL rule measured **0 of 36**.

Result: 36 real `setup.py` go from 4 FAIL to **0 FAIL, 3 WARN**. `build.rs` was
considered and **not** extended: this host has no `build.rs` to measure against, and
`std::process::Command` in one is ordinary (it is how `pkg-config` and `cc` are
invoked), so a rule written without a corpus would only guess. It still reaches
`scan_rust`, whose `unsafe` and `Command` FAILs will over-fire on legitimate build
scripts; that is a known gap, not a covered case.

## Gradle scanning

`scan_gradle()` handles `*.gradle`, `*.gradle.kts`, `gradle.properties` and
`gradle-wrapper.properties`, all **by basename**. The basename branch for
`*.gradle.kts` is essential: its extension is `.kts`, so the extension branch
would send it to `scan_kotlin` — Kotlin *source* rules (`Runtime.exec`, MD5, a
quoted credential) and none of the build constructs below. `foo.main.kts` and
other non-Gradle Kotlin scripts still reach `scan_kotlin`. Plain `*.gradle` had
no entry at all and fell through to `scan_unknown`, recorded PASS.

**A Gradle script is a program, not a declarative file.** Groovy is compiled to a
`Script` subclass and Kotlin to a class, and both are evaluated in full at
**configuration** time: on `gradle tasks`, on `--dry-run`, and automatically when
an IDE imports the project. There is no read-only mode and no declarative stage to
retreat to, so a hostile top-level statement fires before any target is chosen.
`settings.gradle` runs first of all, before any project exists.

**FAIL** — build scripts: `apply from: 'http(s)://…'` (downloads a script and runs
it) · `allowInsecureProtocol = true` (Kotlin: `isAllowInsecureProtocol`) · a process
started from a literal or list, a `ProcessBuilder`, or `Runtime.exec`.
`gradle.properties`: a literal `*.password` / `*.secret` / `*.apiKey` ·
`org.gradle.dependency.verification=off|lenient` · `-javaagent` / `-agentpath` in
`org.gradle.jvmargs`. `gradle-wrapper.properties`: a plaintext `distributionUrl`.
**WARN** — a configuration-time remote fetch · `exec` / `commandLine` / `javaexec` ·
a `trustStore` override · `validateDistributionUrl=false`.

**Calibration is real here.** ~6290 build scripts, 101 `gradle.properties` and 26
wrapper files from gradle/gradle, spring-boot, kafka and elasticsearch. The corpus
is *cloned*, because this host has no `.gradle` file at all, so it measures what real
projects write and not what an AI-generated repository does. The workflow agent's
counts were re-measured independently and agreed once its own `attackdemo/` fixture
directory was excluded.

Two calibration results drove the design, and the first is the CMake `URL` lesson
over again:

- **`url = 'http://…'` matched 21 of 6249 and almost none were repositories** —
  licence urls, developer urls and project homepages in POM metadata. Bare `http://`
  is 341 of 6249. So no rule keys on a URL scheme: Gradle 7+ refuses an `http://`
  repository unless `allowInsecureProtocol` is set, which makes the flag the reliable
  tell and the scheme noise.
- **`.execute()` is also a Gradle API call** — `ArtifactResolutionQuery.execute()` was
  2 of the 3 hits. The spawn rule needs a string literal or a list in front of it.

`ProcessBuilder` is matched **without `new`**. The research agent's pattern required
it; Kotlin has no such keyword, so `ProcessBuilder("sh", …)` — the whole spelling —
would have evaded the rule in every `.gradle.kts`. The fix cost nothing on the
corpus and `gradle_kts/build.gradle.kts` pins it.

**Result on 6413 files** (6412 real, plus one fixture a research agent left in the tree):
**99.6% pass.** The 26 real FAILs are all accounted for: 8 literal `signing.password` values in
Gradle's own publishing docs, 2 `allowInsecureProtocol` in the documentation snippet whose
comment reads *"you shouldn't"*, 2 genuine process spawns, and **14** caught by the universal
credential rule — Gradle's own `credentials { … }` samples with a literal password, Spring Boot's
`"secret"`, `"some-complicated-password"`, and Elasticsearch's dev-run `"elastic-password"`.
That last group was **2 before the bracket fix** (`[^…\s]` had hidden every value containing an
"s") and is 14 now; none is a real secret, each is a literal credential in source, and
`.transit-allow.json` is the mechanism for a documentation or test sample. A missing
`distributionSha256Sum` is deliberately not reported: 20 of 26 real wrappers omit it.

**Not covered:** version catalogs (`libs.versions.toml`); `-SNAPSHOT` and dynamic
versions (71 and 33 of 6249 — dependency hygiene for Layer 3, not an execution
vector). `gradle-wrapper.jar` — the committed binary that `./gradlew` runs before any
code the repo declares — was in this list until `scan_jar` (next sections) took it.

## Java archives (`.jar`, `.war`, `.ear`, `.aar`)

`scan_jar()` handles all four by extension (compared in lower case). A `.jar` used to have
no handler: it fell through to `scan_unknown` and was recorded **PASS**, whatever it
contained. A jar is a ZIP of compiled code, which makes it three problems at once:

- **It is executable code a reviewer cannot read.** So a jar is never silently passed: one
  with nothing wrong is a **WARN** (`jar:vendored_compiled_code_not_reviewable`), and the
  verdict stays PASS. Bytecode is not decompiled, so `Runtime.exec(userInput)` inside a class
  is not found — this scanner inspects the container and what is in it as text, not what the
  code does.
- **The container can lie.** An entry named `../../etc/cron.d/x` escapes the extraction
  directory (zip-slip); a `.class` entry need not be bytecode; a Windows executable can be
  stored as `logo.png`; a native binary can be glued in front of a valid archive.
- **`gradle-wrapper.jar` runs first.** It is committed to nearly every Gradle repository and
  `./gradlew` executes it before any code the repository declares.

The archive is **never extracted to disk**. A helper reads entries through the standard
library (`zipfile`, nothing installed, identical offline) with bounded reads, so a
decompression bomb costs a capped read and not the disk. Every limit is *reported* when it is
reached, because an archive that was not fully read must not look like one that was:

| Limit (env knob) | Default | When reached |
|---|---|---|
| `JAR_MAX_ENTRIES` | 50000 | entries beyond it are not read (WARN) |
| `JAR_READ_BUDGET_MB` | 64 | content beyond it is not read (WARN) |
| `JAR_VIEW_MB` | 32 | text beyond it is not given to the credential rules (WARN) |
| `JAR_MAX_UNCOMPRESSED_MB` | 1024 | a declared size over it is a WARN |
| `JAR_TIME_BUDGET_S` | 90 | the rest of the archive is not read (WARN) |
| nesting | 2 levels | a deeper archive is not opened (WARN) |

Entry **names** are checked for every entry regardless of the first limit, since that needs
only the central directory: padding an archive with 50000 junk entries does not hide a
`../` that follows them (`jar_late_slip.jar`).

**FAIL** — an entry path with `..`, a leading `/` or `\`, or a drive letter · a **symlink** entry
pointing outside the archive, or whose target cannot be read (`unzip` reads methods this
scanner does not, and still creates the link) · a **local file record the central directory
does not list** (see below) · a `.class` entry that is not bytecode · a PE, ELF or Mach-O
executable stored **under a non-native name** or **prepended** to a valid archive · a file named
`.jar` that is not an archive at all · a manifest `Class-Path` naming an `http(s)://` or
`ftp://` jar · `curl|sh`, a `/dev/tcp` reverse shell (`bash -i >& /dev/tcp/…`, not a bare
port probe), encoded PowerShell or `certutil -urlcache` in a resource, a UTF-16 resource, a
**class-file string constant** or the attribute area after the pool · a PEM private key, however
the body is wrapped · any known credential format (the same 18 providers as Layer 4) · and, for
a file named `gradle-wrapper.jar` or `maven-wrapper.jar`, anything outside the expected
`org/gradle/` (`org/apache/maven/`) tree and the `META-INF/` entries real wrappers carry
(`MANIFEST.MF`, `LICENSE`; maven's `pom.properties`), a missing `GradleWrapperMain`
(`MavenWrapperMain`) class, or more than 100 entries. `META-INF/versions/` is the case that
forced the strictness: a wrapper with `Multi-Release: true` and a copy of its main class there
runs the copy.

**WARN** — native libraries named `.so`/`.dll`/`.dylib` · a Java agent (`Premain-Class`,
`Agent-Class`, `Launcher-Agent-Class`) · a `.sh`/`.bat`/`.ps1`/`.exe` entry · a nested
archive · a symlink · an absolute `Class-Path` · duplicate entry names (readers disagree about
which one is used) · encrypted or unreadable entries · a shell launch script before the archive
(Spring Boot's "executable jar") · an offensive-tool name (`mimikatz`…) · and, for **every**
wrapper jar, `jar:wrapper_checksum_must_be_verified`.

**Entries are read the way the JVM reads them, not the way a strict library does.** Python's
`zipfile` refuses an entry whose CRC, local-header name or declared size disagrees with the
central directory, and stops at the declared size. `java.util.zip.ZipFile` and `unzip` honour
none of that: they take the offset and compressed size from the central directory and inflate
until the stream ends. So an entry a strict reader drops is one the JVM still loads. `entry_bytes()`
reads stored and deflated entries directly; each of a bad CRC, a mismatched local name and a
too-small declared size has a fixture. An entry that cannot be decoded at all (LZMA over
bytes that are not LZMA) is reported without blanking the others. The same logic sits behind
the orphan check: JarFile, `unzip` and zipfile follow the central directory, while
`ZipInputStream`, `JarInputStream` and several scanners walk the local headers, so a record
only the local walk sees (`jar_orphan_local.jar`) is an entry some readers never meet and
others do. Gaps between one entry's data and the next entry's header are searched for a
local-header signature.

Three details exist because a real case or a failed attempt forced them:

- **`0xCAFEBABE` is two things.** It is the Java class magic and also the Mach-O *fat* magic.
  `kotlinx-coroutines-core` ships a class stored as `DebugProbesKt.bin`, so a "native binary
  under a non-native name" rule that counts it flags a legitimate library. The native-magic
  list therefore omits it (`jar_safe.jar` carries the same shape). A PE is recognised by
  `e_lfanew` really pointing at `PE\0\0`, not by an `MZ` prefix — `jar_safe.jar` has a text file
  that merely starts with `MZ`.
- **`0xCAFEBABE`, continued.** What separates a class from a fat Mach-O is the next four bytes: a
  class has minor/major version words with major ≥ 45, a fat binary an architecture count of
  1–44. So `0xCAFEBABE` + a count is a Mach-O (a `.class` entry holding one is "not bytecode"),
  while `DebugProbesKt.bin` is still a class.
- **Class files are parsed, not grepped.** String constants sit between binary length fields,
  and a constant's length byte is often a printable letter: a 65-byte string is preceded by `A`,
  and `Acurl …` has no word boundary in front of `curl`. `class_strings()` reads the constant
  pool as structure and falls back to printable runs only if it does not parse. `jar_hostile_class.jar`
  is built so only the parser finds it (mutation: parser off → red).
- **Key material is judged per string, not per view.** The first version handed the credential
  rules one text view with a constant per line. A PEM check — header, then 60 base64 characters
  within five lines — matched `-----BEGIN … PRIVATE KEY-----` followed by a class path such as
  `org/apache/sshd/common/config/keys/loader/openssh/OpenSSHKeyPairResourceParser`, which is 78
  characters of `[A-Za-z0-9/]` and so looks like a base64 body. It failed `sshd-common-2.12.1.jar`.
  The PEM test now runs on each string constant, and on each text resource, separately.

**Calibration.** 365 real jars on this host (Gradle and Maven distributions, Kotlin, Groovy, the
native-platform family — 311 + 51 + a few) and the 24 build-tool wrappers committed in cloned
Gradle projects (5 distinct). The structural FAIL rules fire on **none** of them. What is
reported: 17 jars bundle native libraries, 2 are Java agents (Gradle's own instrumentation agent
and kotlinx-coroutines), 1 nests another archive (`gradle-wrapper-main` contains
`gradle-wrapper.jar`), and 1 exceeds the read budget (`kotlin-compiler-embeddable`, 150 MB
uncompressed, 26130 entries). One jar FAILs, rightly: `google-http-client-1.42.2.jar` embeds a
real PEM private key (a test key, shipped in the production jar) — the same treatment a source
file with a literal key gets. All 24 wrappers come out WARN only. The cost is about 0.1 s per jar.

> **How far to trust that.** The corpus is libraries from two toolchains. It says the rules do not
> misfire on real, well-formed jars; it says almost nothing about how a hostile jar looks, so
> recall rests on fixtures. `.war`, `.ear` and `.aar` are routed to the same scanner because they
> are the same container, but **none exists on this host** and they are unmeasured. For
> `gradle-wrapper.jar` the scanner checks *shape*, not contents: the official checksums
> (`gradle.org/release-checksums`) are not embedded here, so a trojaned jar that keeps the
> `org/gradle/` layout is not detected, which is why every wrapper jar asks for a manual
> checksum check.

**Red-team pass.** After the first version was committed an independent agent was asked to
break it. It reported 15 defects and 3 false positives; the ones that reproduced are fixed, each
with a fixture that was seen red first, and are listed above or in the next paragraph. The defects
were: a `:LOW:` in an entry name downgraded a FAIL (`record_fail` takes severity from the message
text, and archive-controlled text is now neutralised); a CRC, local-name or declared-size mismatch
hid an entry; one undecodable entry blanked the whole inspection; a regex with an unbounded class
went quadratic (a 2.3 KB jar took the pipeline 98 s); UTF-16 resources evaded every text rule; PEM
bodies wrapped under 60 characters evaded the key rule; the shell-pipe rule had a 160-character
window and did not accept `| /bin/sh`; a PE header past 4 KB and a fat Mach-O were not recognised;
a payload in a class file's attribute area was not read; and the console helpers used `echo -e`,
which turns a literal `\033` in a file or entry name into a real escape byte (and fixing that
exposed a second hole, a name containing the raw ESC byte: see "Reports and console output"). False
positives it
found: AppleDouble `._Name.class` forks, `wait-for-it.sh` (a `/dev/tcp` port probe), and
extensionless native helpers, `.pyd` and `.o`.

**Known gaps, stated rather than hidden:**

- **Padding forces a WARN.** Entries and bytes past the limits are not read (WARN
  `jar:inspection_incomplete`), so a jar padded with 17 compressible 4 MB entries and then a
  payload is a WARN, not a FAIL. Treat `inspection_incomplete` as "not inspected" and gate on it
  where that matters. Entry *names* and the central-directory checks are unaffected.
- **Pruned directories.** `build/`, `dist/`, `target/`, `vendor/`, `node_modules/` are skipped by every
  scanner (`DEFAULT_EXCLUDE_DIRS`), so a jar committed under `target/` or `build/libs/` is never
  scanned at all.
- **Bounded windows.** The shell-pipe rule looks 400 characters back from the pipe and the PowerShell
  rule 300 from `-enc`; a longer run evades them. Obfuscated strings (base64, XOR, string
  concatenation across constants) are not followed.
- **Parser differences are checked against Python only.** Which entry a given JVM version prefers
  for a duplicate name, or how it treats a malformed extra field, was not tested on a JVM here.
- **The universal PEM rule** (Layer 4, source files) still needs a 60-character base64 run, so a key
  wrapped at 40 characters evades it in a source file; the jar scanner now totals short lines.
- `unreadable_file` (the helper cannot open the archive at all) is covered at helper level only;
  as root a permission error cannot be produced for a full-pipeline test.

**Not covered:** bytecode semantics (no decompiler) · code hidden in an entry that is not named
`.class` and loaded by a custom classloader · JSP web shells inside a `.war` · archives nested
more than two deep, or `.tar.gz`/`.7z` inside a jar (reported, not opened) · `.hpi`, `.apk`,
`.whl`, `.nupkg` and other ZIP containers, which are not routed.

Tests: `tests/fixtures/make_jar_fixtures.py` regenerates the 52 fixtures byte-for-byte
(`python3 tests/fixtures/make_jar_fixtures.py`). Credential jars are built at run time, so the
repository never holds a contiguous token. The limits are exercised through the env knobs on an
11 KB fixture.

## Office documents

`scan_office()` handles OOXML (`.docx .docm .dotx .dotm .xlsx .xlsm .xlsb .xltx .xltm .xlam .pptx .pptm
.ppsx .ppsm .potx .potm .ppam`), the legacy OLE2 formats (`.doc .dot .xls .xlt .xla .ppt .pot .pps .ppa`),
OpenDocument and its flat and template variants (`.odt .ods .odp .odg .ott .ots .otp .otg .fodt .fods
.fodp .fodg`) and `.rtf`. None had a handler: all fell through to `scan_unknown` and were recorded
**PASS**. A document is a *container*, and what makes one dangerous is what happens when it is opened
or what it carries, not its prose:

- **OOXML and OpenDocument are ZIPs of XML.** A relationship names an attached template, an OLE
  object or an image; fetched from a remote host that is code (remote template injection, Follina)
  or a credential leak (a UNC path makes Windows send the user's NTLM hash). A Word field can be
  `DDEAUTO`, an Excel cell can be `cmd|'/c calc'!A0`.
- **Every VBA macro, in any format, is a compressed module inside an OLE2 compound file (CFB).** The
  module is decompressed (MS-OVBA, with a real decompressor, copy tokens included) and read.
  Excel 4.0 macro sheets, Equation Editor objects and an OLE Package holding an `.exe` are the other
  classic carriers.
- **RTF has no container.** Its objects are hex inside the text, and Word reads them through any
  amount of junk: line breaks and empty groups inside the hex do not stop it, so they do not stop the
  scanner (`office_rtf_obfuscated.rtf`).

**The content is sniffed, the extension is a hint.** Word opens an RTF named `.docx` and an OLE2 file
named `.doc` without complaint. When the content is not an office document at all, the extension
decides: `.dot` is Graphviz, `.pot` is gettext and a `.doc` is sometimes plain text, so those fall
back to `scan_unknown` (where they now FAIL as files no scanner understands); plain text named `.docx` or `.odt` is a WARN; a native executable
named `.docx` is a FAIL.

The document is **never extracted to disk**. A standard-library helper reads parts like Office does
(offset and size from the central directory, deflate inflated to its end; a bad CRC, a mismatched local
name or a too-small declared size hides nothing). XML is read through **one linear tokenizer** that is
aware of `>` inside a quoted attribute, and parts larger than 4 MB are streamed in slices that end after
a closing tag (a 9 MB workbook with ~100 MB of sheet XML takes 2.6 s). What the XML says is read the way
a parser would hand it over, not the way it is spelled:

- **Names are compared without their prefix.** A namespace prefix is arbitrary — only the URI it is bound
  to means anything — so `x:instrText` is a field instruction exactly as `w:instrText` is. When two
  attributes share a local name under different prefixes (`Type` and `x:Type`) **both** values are kept:
  the one a reader uses is among them whichever it is, and a scanner that kept the first or the last
  could be pointed at the harmless one.
- **Encoding.** A byte-order mark, the shape of an unmarked UTF-16/32 `<`, or the declaration decides the
  codec; Office reads UTF-16 parts and a decoder that assumed UTF-8 saw mojibake.
- **Comments, processing instructions and CDATA** are removed or turned into character data before any
  rule runs: `DD<!-- x -->EAUTO` and a CDATA-wrapped instruction are the same text to Word.
- **A part is what the package says it is.** `[Content_Types].xml` and every relationship (internal
  targets resolved against the source part's folder, absolute `/…` targets from the root) say which part
  is the main document, a macro sheet, a VBA project, an embedded package or an ActiveX control, so each
  works wherever it is stored (`doc/main.dat`, `xl/ms/sheet2.xml`, `word/data/macros.dat`). The old
  name-based test (`word/`, `xl/macrosheets/`, `vbaProject.bin`) is kept as well. An OLE file stored under
  a name nothing points at is recognised by its magic. A rule applies to a slice that contains what it
  looks for (a plain substring test gates each one) and not to a part with a particular name.

Flat OPC (a package written out as one XML file, parts inline and binary parts in base64), Word 2003 XML
and Excel 2003 XML are recognised by their namespace whatever the extension — Word opens them — and read
with the same rules. Every limit is *reported* when reached:

| Limit (env knob) | Default | When reached |
|---|---|---|
| `OFFICE_MAX_ENTRIES` | 20000 | parts beyond it are not read (WARN) |
| `OFFICE_READ_BUDGET_MB` | 256 | content beyond it is not read (WARN) |
| `OFFICE_TIME_BUDGET_S` | 90 | the rest of the document is not read (WARN) |
| nesting | 3 levels | a deeper object is not opened (WARN) |

Part **names** are checked for every part regardless of the first limit.

The time budget is checked between parts, but one pattern run on one hostile part cannot be interrupted
by a check. So **both helpers arm an alarm** at the budget plus ten seconds: the regex engine polls for
signals, the alarm fires inside a pattern that has run away, and what was found before it is printed and
reported as `inspection_incomplete` ("the analysis was stopped"). The alarm is the backstop and not the
fix — the tests still require every adversarial input to finish on its own within 20 s — and a test that
replaces `run()` with a loop checks that the alarm works. Every byte read from a compound file is charged
to the read budget (several directory entries can share one sector chain), and at most 5000 embedded
objects of one compound file are examined.

**FAIL** — a VBA macro that starts a program or downloads (`Shell`, `CreateObject("WScript.Shell")`,
`URLDownloadToFile`, PowerShell, `kernel32` shellcode calls — the finding names the module and any
auto-run procedure) · a DDE / `DDEAUTO` field (the fragments of a field are joined across runs and
across 4 MB slices), a `cmd|'…'!A0` formula or a `ddeLink` to a shell · an Excel 4.0 macro sheet that
is hidden or calls `EXEC` / `CALL` / `REGISTER` · an `attachedTemplate` over http(s)/ftp (remote
template injection) or an `oleObject` / `frame` / `subDocument` / `package` relationship from a remote
host (the Follina shape) · a link whose scheme is `ms-msdt:`, `mhtml:`, `search-ms:`, `javascript:` or
`vbscript:` · a UNC path (`\\host\share`, `file://host/…`, `smb://`, `cifs://`) in anything but a
hyperlink · a Word `INCLUDETEXT` / `INCLUDEPICTURE` / `LINK` / `IMPORT` field aimed at a remote host or
a UNC path (written with one backslash or two: the field text is compared both ways) · a PowerPoint
`ppaction://program` hyperlink (an action that starts a program) · an
embedded executable or script (a PE, ELF or Mach-O, an `.exe` `.js` `.vbs` …) — also stored under a
document name (`word/media/image1.png`) or inside an OLE Package · an Equation Editor object whose
stream carries a command or URL (the CVE-2017-11882 family), also inside an RTF alternate-format chunk
· an XML part with an external `ENTITY` (XXE for whatever parses the document next) · a part named
`../…` (zip-slip) · a PEM private key or any of the 18 known credential formats in the text · RTF: a
linked object with `\objautlink` and `\objupdate` fetching from a remote source, `{\*\template …}`
over http(s) · OpenDocument: a macro **embedded in the document** and bound to `office:load` /
`office:new` / `office:create` / `office:view-created`, or a StarBasic / Python / BeanShell script that
calls `Shell`, `os.system`, `subprocess`, sockets, `urllib`, `ctypes` …

**WARN** — any VBA macro, one that runs when the document opens, a macro in a `.docx` / `.xlsx` /
`.pptx` extension (a disguised macro file) · a visible Excel 4.0 macro sheet · ActiveX controls ·
embedded OLE objects that **cannot be read as an office document**, an Equation object without a
payload · a `ppaction://macro` action, a hyperlink whose target is an executable · an image or other content fetched from
http(s) when the document opens, a hyperlink to a file share · a DDE link to an ordinary program ·
an alternate-format chunk (`afchunk`) · a bare `DOCTYPE` · an ODF macro, or a hyperlink that runs one
on click, an ODF resource linked from http(s) or a file path · an RTF embedded OLE object · encrypted
content (reported, not opened), a container that cannot be parsed, a VBA project whose source cannot
be read, every limit reached. A document with nothing to report is **PASS**: it is data, not code
(unlike a jar).

**An embedded object that is itself an office document is analysed, not reported.** Every chart in a
`.docx` or `.pptx` comes with an embedded workbook (`word/embeddings/Microsoft_Excel_Sheet1.xlsx`, or a
`Workbook` stream in a legacy `ObjectPool`), and the first version warned about each one: found by
scanning 30 documents with charts, pictures and tables, which all came out WARN. An embedded
OOXML / ODF / CFB / RTF file is now opened through the same analysis (three levels deep); one that
analyses clean is unremarkable and one with a macro is a FAIL exactly as if it were the top-level
file. Only an object that stays opaque — a ZIP that is not an office document, an unknown binary — is
`office:contains_embedded_object`, and a nested non-office ZIP does not make the *document* look
like "not an office document". An OOXML package wrapped in an OLE object (a stream named `Package`)
is opened the same way, and a legacy `.ppt` keeps its OLE objects in zlib-compressed `ExOleObjStg`
records, which are inflated and read (so a macro in a `.ppt` is found). The `.ppt` macro fixture is a
**simplified** PowerPoint structure — `olevba` does not recognise it as having a macro — and the record
format was checked against a real LibreOffice-written `.ppt`, not against a PowerPoint-authored macro
deck, so that route is less proven than the others.

**RTF fragments.** pandoc writes an RTF *fragment* with no `{\rtf` header; it is read as plain text and
warned about as one, not scanned as RTF.

**Document prose is not searched for hostile strings.** A manual that says "pipe curl into sh" is
ordinary. The hostile-string rules (`curl | sh`, encoded PowerShell, `certutil -urlcache`) run on
code-bearing content only — macro source, field codes, formulas, ODF scripts. Credentials and PEM
keys are searched in the text of the document, through the same rules as Layer 4 (a PEM key pasted
into Word is one paragraph per line, so a paragraph ends a line).

**Calibration, and what it changed.** 123 real OpenDocument templates (LibreOffice's own), the
python-docx and python-pptx defaults and pandoc's RTF template on this host, plus 62 documents
LibreOffice converted to every format (`.doc .xls .ppt .odt .ods .odp .rtf .docx .xlsx .pptx .fodt
.fods .dotx .ott`) from sources built with python-docx, openpyxl and python-pptx: **187 documents, 17
extensions, no finding of any kind.** A second set of **30** with charts, pictures, tables, notes and
headers (the same converters) found the embedded-workbook noise described above and passes clean
after it. Three things the real files taught that no fixture would have:

- Every OpenDocument file declares the `script:` namespace, so a rule on that string fails **100%** of
  them. Macros are `Basic/` and `Scripts/` parts and `<script:event-listener>` elements.
- **10 of the 123 templates bind an event to a macro** — but to `application:Template.Correspondence.Main`,
  a macro the *application* ships, not one the document carries. A document-embedded macro on
  `office:load` is the attack; an `application:` binding is not (`office_safe.odt` carries the shape).
- `meta:template` names the template a document was made from, with a `file:///…` href, so every
  document made from a template has an "external link" in `meta.xml`. `meta.xml` and `settings.xml` are
  not searched for links.

**Fixtures are validated against independent readers**, not just against this scanner: `olefile` opens
every compound file the generator writes, `olevba` extracts the VBA source and flags the same auto-run
procedures and keywords, `rtfobj` finds the objects in every RTF (including the obfuscated one),
python-docx / openpyxl / python-pptx open the benign OOXML, and LibreOffice converts it. The generator
carries a CFB writer and a real MS-OVBA compressor, so the scanner's decompressor is exercised on copy
tokens as well as literals.

**Two denial-of-service classes were found by feeding the helper adversarial input**, both are
tested, and a third turned up in the review: a flat OpenDocument file with `<script:module ` repeated
300,000 times ran for over a minute under `<script:module\b[^>]*>(.*?)</script:module>`, an opener
that never closes rescanning to the end of the input every time. It is now `str.find`, and the tag
strip in the macro path is `<[^<>]*>` (each character is visited at most twice). A lint test fails if
`transit/containers/jar.py` or `office.py` (the helpers behind `_jar_facts` / `_office_facts`) contains `[^>]*`, `[^>]+`, `.*?` or `.+?` again. First: patterns that reached into a tag with `[^>]*` or `.*?` went quadratic. Bounding them to
`{0,4000}` was **not enough** — `<a<a<a…` (a 3 KB document) still ran for over a minute, and
`<w:instrText>` repeated 300,000 times for 32 s. The fix is structural: one tokenizer whose tag pattern
is deterministic, and no pattern ever reaches into a tag. Second: `[^>]*` is also *wrong*, because `>` is
legal inside a quoted attribute value, so an attacker can put one before the attribute that matters
(`office_gt_attr.docx`); single-quoted attributes had the same problem. RTF group scanning counts its
steps over all groups and jumps between the characters that matter, so an unterminated group at every
object does not cost the whole file each time.

**Red-team pass.** After the scanner passed its own suite, 187 + 30 real documents and a 97-mutation run, an
independent agent was asked to break it. Seven defects reproduced, each is fixed with a fixture seen red
first, and each is a class and not an instance:

1. **Literal prefixes.** `w:instrText`, `xl/` formulas as `f` and `script:event-listener` were compared as
   text, so renaming the prefix hid a DDE field, a DDE formula and an auto-running ODF macro (the last was
   confirmed by driving LibreOffice: the macro really ran).
2. **Literal paths.** The main part, macro sheets and VBA projects were found by file name; OPC lets any
   name do, so `doc/main.dat` or `xl/ms/sheet2.xml` was never inspected.
3. **UTF-8 only.** A UTF-16 relationships part (a remote template) and a UTF-16 main part were mojibake.
4. **Comments and CDATA inside a field** split `DDEAUTO` or hid it.
5. **XXE window.** The `SYSTEM` keyword was searched in the 2000 characters after `<!ENTITY`, and only the
   first 100 declarations were examined: whitespace, or a hundred harmless entities, hid an external one.
6. **CVE-2017-0199** — an RTF `OLE2Link` object stores its URL as UTF-16 inside a URL moniker, which an
   ASCII search never saw (reported as a WARN). A moniker in a legacy `.doc` object is the same finding.
7. **Quadratic work.** The auto-run finder (`^\s*` with `re.M`: a 2 KB module of blank lines), the
   `Lib "kernel32"[^\n]*API` pattern, and the per-storage child lookup in a compound file with 20,000
   embedded objects (68 s) — which is why the alarm above exists. Declarations were also judged in the
   wrong order: `Declare Function VirtualAlloc Lib "kernel32"` has the API name *before* `Lib`, which the
   pattern never matched, and a declaration can continue on the next line. A declaration is now judged as
   one statement. `RtlMoveMemory` alone is `CopyMemory`, which ordinary code declares, and no longer blocks.

**Second round.** The same exercise on the fixed code, one agent per format family, with real LibreOffice
as the oracle for what a document does on open: thirteen candidates, all reproduced, all fixed, again as
classes:

- **Names.** The tokenizer required `[A-Za-z_]` to start a name, so a prefix such as `é:` — or one holding
  U+00B7 — made an element invisible. A name is now anything XML allows.
- **Attribute values are character data.** `TargetMode="Ext&#101;rnal"`, `fldCharType="b&#101;gin"` and
  `state="&#104;idden"` are `External`, `begin` and `hidden` to every parser; `attrs()` now decodes each
  value once, and the hidden-sheet test reads the attribute instead of searching the raw text for the word.
- **Field syntax.** `INCLUDEPICTURE \d "\\host\x"` puts a switch before the file name and
  `LINK Excel.Sheet.8 "\\host\x"` a class name; every argument is now examined, switches skipped.
- **ODF.** `mimetype` is found wherever it is in the archive (or the manifest identifies the package), and
  three more events run a document macro while LibreOffice opens a document — measured, by loading each
  event binding in LibreOffice 24.2 through UNO: `dom:DOMFocusIn`, `office:layout-finished` (text) and
  `office:page-count-change` (text). `office:load` and `office:activate` did not fire there; they stay on the
  list because they cost nothing.
- **Legacy.** A macro sheet with `Auto_Close`/`Auto_Activate`/`Auto_Deactivate` or a command line is not
  just "a visible macro sheet" (BIFF formulas are tokens, not text, so this reads the strings in the
  stream — see the known gaps); an Equation object recognised by CLSID or `CompObj` is searched for a payload
  in all of its streams, whatever they are called; a `\x01Ole` stream is searched in full.
- **RTF.** A control word that does nothing (`\additive`) before `DDEAUTO` or a template target, a `\'44`
  hex escape inside the keyword, and `\binN` — whose N raw bytes are *data*, a `}` among them — all defeated
  group tracking. Field and template text is now read the way Word reads it (`rtf_plain`), `\binN` is
  honoured in group tracking and in `\objdata`, and an `INCLUDEPICTURE` in an RTF is checked like one in a
  `.docx`.
- **Routing.** Word opens an RTF whatever the file is called, so a file named `.txt`, `.log` or with no
  extension whose first kilobyte contains `{\rtf` goes to the office scanner (a builtin `read`, no fork per
  file), and a `.xml` that is Flat OPC or Word/Excel 2003 XML is scanned as a document as well.

The first round's verifiers were cut short by a usage limit, so nine of the thirteen were reproduced by hand
instead; the survivors of both rounds are in `tests/fixtures/rules/office_rt_*` and `office_rt2_*`.

**Third round.** Three more agents (robustness, format gaps, attacks on the fixes); a usage limit again cut the
verification short, so the candidates were reproduced by hand. Eight of the gap findings and six of the
robustness candidates were real:

- **A gate on the raw text is a bug.** The DDE-formula rule ran only when the slice contained a `|`, and the
  PowerPoint rule only when it contained `ppaction://`: written `&#124;` and `ppaction:&#47;/program` they never
  ran. Gates now test for what cannot be encoded (an `<f>` element, the attribute name `action`).
- **A DDE service is any name.** `=MSEXCEL|'..\..\cmd.exe /c calc'!A0` starts a shell through the service that is
  always installed. A DDE formula, `ddeLink`, ODF `DDE()` call or `dde-application` now blocks when the service
  **or the topic** names a shell or a program (`dde_kind`), and is a WARN for any other service. ODF formulas are
  entity-decoded first (`&quot;` and `&#34;` are both a quote).
- **HYPERLINK is a field.** `HYPERLINK "ms-msdt:…"` fails like the same address as a relationship; a `\\host` target is
  a WARN. Legacy `.xls` DDE links and external workbooks live in `SUPBOOK` records (`application\x03topic`) and are
  read; legacy `.doc` DDE is matched without regard to case and with a path before the shell.
- **External entities in every part**, including `_rels/.rels`, ODF `meta.xml`, `settings.xml` and the manifest.
- **Packages that are two things are both.** A `.docx` with a stray `mimetype` entry and an `.odt` with a stray
  `[Content_Types].xml` are read as OOXML *and* as ODF; a part nobody can read no longer stops the others (an
  ODF part, or a relationships part); a `.rels` outside `_rels/` is read as XML too.
- **Executables.** `.xll`, `.url`, `.scf`, `.inf`, `.application`, `.settingcontent-ms` and friends join the list, and
  a PE whose header lies past the first 4 KB is still a PE. `WinExec`, `CreateProcess`, `URLDownloadToCacheFile`,
  `InternetOpenUrl` and `GetObject("script:…")` are program launchers or downloaders in a macro;
  `CreateObject("MSXML2.DOMDocument")` parses XML and is not.
- **False positives.** `mailto:a@b.com` and `http://example.com` were reported as "hyperlink targets a program"
  (`.com` is also a TLD); a `.com` counts only for a file path.
- **Bounds.** Storages nested more than 64 deep (a tuple path per entry: quadratic memory), 200 nested `\object`
  groups around one large `objdata` (38 s), relationship parts that never counted against the read budget,
  and VBA directory entries that share one module chain (read once, 32 MB in all) are bounded and reported.
- **Routing.** A sniffed RTF must *start* with `{\rtf`: the first version took any file that mentioned it in its
  first kilobyte, so an extensionless shell script with that text in a comment was never scanned as a script.
- **The Excel report** wrote repository file names into cells, and `=HYPERLINK(…)` or `@SUM(…)` became a live formula
  in the reviewer's Excel. Cells that could be read as one are now stored as text.

Not on the report but found while fixing it: a tracked-deleted field instruction (`w:delInstrText`)
returns when the change is rejected, so it is read; the slice-straddling test passed without the code it
was written for (an instruction with no `begin` is reported anyway) and now splits `DD` from `EAUTO`
across two 4 MB slices; and a `.docx` that is really Flat OPC, Word 2003 XML or an OLE file under another
name used to be a "not an office document" WARN.

**Known gaps, stated rather than hidden:**

- **Obfuscated VBA** (string building, `Chr()` chains, `StrReverse`) is not followed; an auto-running macro
  with no recognisable dangerous call is only a WARN. **VBA stomping** (source removed, p-code kept) shows
  as a macro whose source cannot be read.
- **Password-protected documents** are reported, not opened.
- **Padding forces a WARN**: parts and bytes past the limits are not read, so a document padded past the
  budget and then carrying a payload is `office:inspection_incomplete`, not a FAIL. Part names and
  relationships in the parts that were read are unaffected. Treat that message as "not inspected".
- **`.xlsb`** is a ZIP of binary parts: relationships, macros and macro sheets are read, but a DDE formula
  inside `xl/worksheets/*.bin` is not.
- **Not routed:** `.one` (OneNote), `.pub`, `.vsd`, `.msg`, `.csv`/`.tsv`/`.slk` formula injection, and
  anything that merely contains a document (a `.zip`, an `.iso`, an `.eml` attachment). Word also opens
  HTML and MHT written to a `.doc`; that is read as plain text.
- **Internal DTD entities** are not expanded: a field instruction written as `&dde;` with the text
  declared in a `DOCTYPE` is reported as a bare `DOCTYPE` (WARN). Word itself refuses a DOCTYPE; other
  readers may not.
- **Excel 2003 XML** is read for `ss:Formula` DDE only; its other constructs are not.
- **Not parsed at all:** the attached template of a legacy `.doc` (`SttbfAssoc`), a mail-merge or query
  connection string (`w:mailMerge`, `xl/connections.xml` `dbPr`), and `DATABASE` / `RD` fields. An external
  *relationship* to any of them is read; a path held only in an attribute value or a field is not.
- **Legacy macro-sheet formulas** are BIFF tokens, not text. The scanner reads the strings in the workbook
  stream (a command line, `URLDownloadToFile`, an `Auto_*` name) and the hidden flag of the sheet; a visible
  macro sheet that runs a program through tokens only (`EXEC` as a function id, built from pieces) is reported
  as a macro sheet, not blocked.
- Calibration is **libraries and templates**, not a corpus of macro-bearing business documents: none of
  the 217 has a macro, a DDE field or a remote link, so what the rules do on a hostile document rests on
  fixtures.

Tests: `tests/fixtures/make_office_fixtures.py` regenerates the fixtures byte-for-byte
(`python3 tests/fixtures/make_office_fixtures.py`); credential documents are built at run time so the
repository never holds a contiguous token. The limits, a helper that cannot open a file, eight
pathological inputs and a DDE field whose instruction lies in a later 4 MB slice than its `begin` are
all exercised.

## Native executables by content (any file, any offset, encoded)

An executable used to be caught only when its name said so (`.so .dll .dylib .exe .elf .bin`) or when `file` called it
`x-executable`, `x-sharedlib` or `x-dosexec` under an unknown extension. Measured on this host, **22% of the real ELF, PE and
Mach-O files (938 of 4,256) passed under a harmless name**: `file` 5.45 calls a PIE executable `x-pie-executable`, a Mach-O
`x-mach-binary` and a PE `vnd.microsoft.portable-executable`, and `scan_unknown` listed none of them. A PIE ELF named
`a.txt`, an ELF appended to a text file or a PNG, an ELF carried as base64 or a C array, and any file under `node_modules`,
`vendor`, `build`, `dist`, `target` or `.venv` (pruned from the per-file loop, yet zipped into the approved archive by
`ai_transit.sh`) all passed.

`scan_native_sweep()` (shell and Python engine) runs **`transit/scanners/native.py` once per scan**, after the per-file loop,
and records what it reports. Both engines run the same program, so they cannot disagree; each engine is about 25 lines.

- **What counts.** A header that is really an executable, **at any offset of any file**: ELF (the magic, a type 1 to 4 and a
  machine: the Linux kernel ignores every other field, so a stricter test would be an evasion; both byte orders; every
  architecture), PE (`MZ` whose `e_lfanew`, read with `pread` wherever it points, lands on `PE\0\0`; exe or dll), Mach-O
  (thin, four magics, plausible header; fat, whose first slice starts with a thin magic, which also separates it from a Java
  class). A bare `MZ` or `\x7fELF` is **not** a finding: `MZ` is in 742 of 102,026 ordinary files and only 2 of them held an
  executable. Static libraries, `.o` and `.ko` are native code and fail.
- **Encoded forms.** Each is turned into a byte stream that **tolerates what is around it** (indentation, `# ` and `> `
  prefixes, comments, line wrapping at any width, other text), and the stream is judged by the same test at any offset:
  base64 and base64url (every character outside the alphabet is dropped, `=` ends a stream, all four alignments, a partial last
  group is padded); hex (every non-hex character dropped, both parities; `xxd`, `hexdump -C` and `od` dumps with their offsets
  and gutters); `0x` byte arrays and 16/32-bit word arrays (C, Python, Go, PowerShell, JSON strings, with comments and `L`/`u8`
  suffixes); decimal and signed-decimal lists (Python, JSON, Java `byte[]`, followed from a header's first bytes);
  `\x` and octal escapes with adjacent literals joined (`repr(bytes)`, `msfvenom -f c`, `printf`); UTF-16 text of any of these
  (PowerShell's `>`); the first 4 KB under a single-byte XOR or ADD. A decoded blob is also searched, at any offset and one level
  deep, for **gzip, zlib, zip, bzip2 and xz data, read as a loader reads it**: raw deflate (a bad CRC or Adler sum stops nobody), a
  zip walked by its local headers (a lying size, an encrypted neighbour, a 2000-entry directory hide nothing), gzip members one
  after the other. **A marker is never reported without the decoded header behind it, and a decoded header needs at least 64
  bytes from its start on** (a two-line `hexdump -C` of an ELF header in a manual is not a program).
- **Scope.** The helper walks the tree itself (iteratively: a tree 1,500 levels deep is fine): no directory pruned,
  `.transitignore` and diff mode do not apply, nothing is followed through a symlink, a FIFO is not opened. Left out:
  `<root>/.git/objects` (zlib objects; a nested `.git/objects` **is** read, because only the root `.git` is removed before the
  archive is made) and `--skip DIR` (the pipeline's own `WORK_DIR`).
- **Who owns a file.** A file whose extension has a scanner of its own keeps that scanner's verdict **only when its content is what
  the extension says**: `.so .dll .dylib .exe .elf .bin` always (`scan_binary` fails them on the extension), and a `.zip .jar .docx
  .xlsx .odt…` that starts with `PK`, a `.doc .xls .ppt…` with an OLE2, zip or RTF start, a `.rtf` with `{\rtf`, a `.pdf` with
  `%PDF-`, a `.gz .bz2 .xz` with its magic, a `.tar` with `ustar`. A raw ELF named `report.pdf`, base64 text named `y.doc`, a
  `.docx` that is plain text, and a **`Makefile.so` or `Dockerfile.zip`** (`classify_file` reads those names before the extension)
  are read like any other file. A real container with a payload appended to it is its owner's job (see the gaps).
- **Findings** are `record_fail_hard`: **the repository's own `.transit-allow.json` and `--min-severity` cannot lower them**
  (shown by experiment: an allowlist entry turned the `office_elf.docx` FAIL into a PASS, and a test now pins the opposite, also for
  an ELF named `.docx` or `.pdf`). The scanners that own an extension keep their own allowlist behaviour, so an operator who allows
  a `.so` or a `.zip` by name still can. Messages are built by the helper from closed tables, never from repository text (a file
  named `x.:low:` would otherwise downgrade its own finding): `CWE-506:hidden_native_executable:<kind>:offset_<N>`,
  `CWE-506:encoded_native_executable:<kind>:<base64|hex|hex_array|decimal_array|escaped_bytes|masked_bytes>[_compressed]`,
  `<kind>` being `ELF_<arch>_<exec|shared|object|core>`, `PE_<arch>_<exe|dll>`, `MachO_<arch>_<type>` or `MachO_fat`. At most
  `NATIVE_MAX_FINDINGS` (200) are listed, then one `…:more_files_not_listed:count_<N>` (the bash engine pays 60 to 90 ms per FAIL).
- **Not looking is never a pass.** A helper that exits non-zero, ends without its closing record or announces another record
  count is `engine:native_scan_failed`. Everything else the helper could not finish is `engine:native_scan_incomplete:<reason>`, a
  FAIL on the file (or on `.`) that never stops the other files: `time_budget` (`NATIVE_TIME_BUDGET_S`, 120 s for the whole run;
  step 1 over every file completes before the encoded forms start), `unreadable_file`, `unreadable_directory`, `decode_limit` (a
  decoded blob that decompresses to more than 256 MiB), `decode_unsupported` (a plausible zip member stored with deflate64 or PPMd),
  `memory`, `internal_error` (the findings found so far are still reported). There is no coverage key: it would have changed all
  26 golden reports for nothing the verdict does not already say. The console line is a warning, not `[OK]`, when anything was
  unfinished.
- **Cost.** About 15 to 20 s per GB with everything on (this host: 4.3 GB in 65 s, 165,000 files and 8 GB in under 3 minutes),
  double that when the machine is shared. A repository at the 500 MB fetch limit takes about 10 s; a multi-gigabyte local scan
  may need `NATIVE_TIME_BUDGET_S` raised. Memory is bounded: a 30 MB list of numbers, 24 MB of hex pairs or 32 MB of octal escapes
  peak below 125 MB (the first version held 1.5 to 3.8 GB: regex runs over one gigantic match).

**Calibration and review.** 165,338 real files on this host (`/usr /opt /etc /var /home /root /srv`, 8 GB), no error and no
incomplete run: 2,327 findings, of which the 2,143 at offset 0 are all ELF, PE or Mach-O according to `file` (0 differ) and the
rest each hold a real executable (ELF objects in `.a` and `.rlib` archives, the JDK `lib/modules`, a PHAR with a PE, CMake's
`.vsmacros`, Go's base64, hex-array and fuzz-seed test data, a jar that starts with a PE). Two false-positive classes appeared in a
second calibration of the tolerant decoders and are fixed (a zip header decoded from source that talks about zip files, and a
two-line hexdump of an ELF header in a manual). Fixtures: 159 hidden executables found with the expected kind, 51 near-misses and owned files
(text about `MZ`, `elf.h`, magic tables, base64 of text, of a PNG or of package-lock integrity hashes, a zip or gzip of text, UTF-16
prose, CSV with header-looking numbers, uint32 constant tables, `hexdump` and `xxd` of text, ELF-header excerpts in a manual, a
Java class, wasm) not reported. Mutation-tested: 15 mutations of the first helper each turned an assertion red; using
`record_fail` instead of `record_fail_hard` turns the allowlist assertion red in both engines. **Two independent red-team reviews**
then attacked it, one for evasions and one for robustness and parity: 34 of their 43 evasion files and 5 of the engine-side defects
were real, and every one that reproduced is fixed and pinned (nested `.git/objects` shipped, `Makefile.so` and a raw ELF named
`.pdf` passed, a base64 payload ended by indentation or `-`/`_`, UTF-16 text, the last base64 group dropped, zip 33rd entry, an
encrypted or bad-CRC member, a second gzip member, a 16 MiB prefix, hex dumps with offsets, arrays with comments, signed Java
bytes, adjacent string literals, a wrong first-hit offset, a 1,000-level directory tree killing the helper, regex memory, silent
decode caps). One Python precedence slip (`data[0] & 0x0F == 8` is `data[0] & False`) was found by a fixture.

**Known gaps, stated rather than hidden:**

- Not decoded: multi-byte XOR, RC4, AES or any custom cipher; a XOR-masked payload that is not at offset 0 or is inside an encoded
  blob; base64 of base64, reversed or uuencoded text; a payload split across files; a zlib stream that needs a preset dictionary;
  a zip member stored with a method other than store, deflate, bzip2 or LZMA (deflate64 and PPMd are an E record, AES is skipped);
  base64 lines that each start with letters (`data: …` on every line); hex dumps wider than 16 bytes per line; `(byte)0x7f` and
  `%7f%45` spellings; UTF-32 and EBCDIC text. Compressed data is read one level deep.
- **An executable smaller than 64 bytes inside encoded text is not found** (a 45-byte ELF in base64 passes; the same bytes raw, or
  XOR-masked at the start of a file, are found): that is the price of not flagging manuals that show an ELF header.
- A real container with a payload appended or embedded keeps its owner's verdict: an ELF appended to a valid PDF after `%%EOF`, to a
  zip, a jar or an Office document, or stored inside them. Containers are not opened (wheels, APKs, NuGet packages, `.7z`, `.rar`,
  `.deb`): a native file inside a `.whl` or `.jmod` is seen only when one of the decoders happens to hand the container's bytes to the
  zip reader (a binary file with 16 escape-like sequences), so do not rely on it.
- Bytecode (wasm, Java class, DEX, `.pyc`), scripts, launchers (`.lnk .hta .vbs`), packed or encrypted payloads, raw shellcode and DOS
  COM files (no header) and 16-bit NE/LE/LX executables are not detected.
- A file over 32 MB is decoded in 8 MB slices that overlap by 64 KB: an encoded PE whose `e_lfanew` points more than 64 KB past its own
  header may be missed. Raw headers are found at every offset (tested around the chunk boundaries).
- Windows and macOS recall is measured on 67 PE and 14 Mach-O files that happen to live on a Linux host, plus constructed headers;
  the loaders' tolerance on those platforms is reasoned, not measured.
- A sparse multi-gigabyte file costs real read time; the time budget makes a result depend on the machine only when it is reached, and
  then it is a FAIL. A scan root whose own name is not valid UTF-8 stops the report writer (`report_json.py`), which is older than this check.

Tests: Layer N of `tests/run_tests.sh` (both engines), fixtures built at run time by `tests/fixtures/make_native_fixtures.py` (the
repository holds no contiguous executable and no encoded one: its own scanner would flag it).

## Package manifests

`package.json`, `composer.json` and `requirements*.txt` / `constraints*.txt` are
routed **by basename**. Before, the first two ended in `.json` and got one
credential grep, and the third ended in `.txt` and went to the documentation
scanner — so the thing that matters in a manifest, code that runs when
dependencies are installed, was never examined.

**npm.** `preinstall`, `install` and `postinstall` run on every `npm install`, and
`prepare` on a bare one, so a hostile hook fires before anything is built or
reviewed.

- **FAIL** a lifecycle hook that pipes a download into a shell · a hook that
  decodes base64 (or opens a `/dev/tcp` socket, or `nc -e`) into a shell · a
  dependency on `http://`, `git://` or `git+http://`.
- **WARN** an install-time hook being present · a non-lifecycle script that pipes
  or fetches · a dependency from a git or tarball URL rather than the registry.

**Composer.** The same hook rules over `post-install-cmd` and friends. A hook
beginning `@` (a script reference) or containing `::` (a PHP callable) is skipped:
only a shell command line can fetch and execute. **FAIL** also on
`"secure-http": false` or an `http://` repository.

**pip.** **FAIL** an index, `-f`, or requirement over `http://` or `git://`, and
credentials embedded in a URL. **WARN** `--trusted-host` (TLS verification off for
that host), `--extra-index-url` (dependency confusion: pip takes the highest
version from *any* index), and a VCS requirement not pinned to a commit.

**JSON is parsed, not grepped.** A key can be written `"post\u0069nstall"`, which
npm reads as `postinstall` and a pattern never sees. `pkg_escaped/package.json`
has no literal `postinstall` anywhere in the file, and the assertion on it goes
red if parsing is disabled — which is how it was verified. Invalid JSON falls back
to patterns on the raw text with a WARN saying so; there that fallback may FAIL on
a hook but only WARN on a plaintext URL, because without parsing a dependency
cannot be told from the `repository.url` of most published packages.

> **Two bugs the real corpus caught that no fixture could.** The first version
> treated *empty* fact output as "could not parse"; a valid manifest with nothing
> to report prints nothing, so 1172 of 1193 real files took the weaker fallback. And
> that fallback matched any `"url": "git://github.com/…"`, failing 154 of them. The
> fix makes parsing success an explicit `FACT parsed`.

**Calibration is weak here, and this section would be wrong to claim otherwise.**
Of 1193 real `package.json`, **0 fail, 27 warn**; of 47 `requirements.txt`, 0 fail.
But the corpus is mostly published packages under `node_modules`, not application
roots, so it says little about how often an AI-generated repository's own
manifest carries an install hook (2 of 1193 here). The FAIL rules rest on what the
constructs mean, not on a measured rate.

A dependency *name* ending in `token` (`"csrf-token": "^2.0.0"`) sits in the same
key position as a credential, so the JSON credential rule excludes semver-shaped
values. `pkg_safe/package.json` carries that near-miss.

**Not covered:** lockfiles (`package-lock.json`, `yarn.lock`, `go.sum`) — generated
integrity data, large, and little rule value; `go.mod` (cannot execute anything);
`meson_options.txt` (declarative).

## XML, Maven and Ant

`scan_xml()` handles `.xml` and `.pom`. `pom.xml` and Ant's `build.xml` have no
scanner of their own: they arrive here, so everything in this section is what a
Maven or Ant repository gets.

**XXE needs an entity that points at something, not a DOCTYPE.** A bare
`<!DOCTYPE` failed **736 of 3362** real XML files (22%) — `toolbar` 390,
`feature` 82, `rss` 50, `node` 45 — and a bare `<!ENTITY` failed 8 more, every
one a text shortcut (`&nbsp;`) or a W3C HTML DTD reference. The rules are now:

- **FAIL** `xxe_external_entity_references_a_resource` — `<!ENTITY … SYSTEM` with
  a `file:`, `expect:`, `php:`, `gopher:`, `jar:`, `netdoc:`, `ftp:`, `http(s):`
  or absolute-path target.
- **FAIL** `xml_entity_expansion_bomb` — four or more named entity references in
  one entity value (`&#160;` is a character reference and does not count).
- **WARN** `xml_declares_an_external_entity` — a relative `SYSTEM` include
  (DocBook) or a `PUBLIC` DTD reference.

The match runs on the file with **newlines folded** (`grep_flat`), because an
`<!ENTITY` split across lines is still a declaration and a line-based rule is
evaded by pressing Return. It also runs on a **comment-stripped view**:
Maven's own shipped `settings.xml` documents its credentials inside `<!-- -->`,
and an `<!ENTITY` in a comment is not a declaration. Both properties have a
fixture and were confirmed by mutation — disable either and an assertion goes red.

**Credentials key on the element name.** The old rule let `[^>]*>` run from a
`token`-ish *attribute* across the rest of the tag into a later element's closing
tag, so checkstyle's `tokens="LITERAL_DO,…"` and the sentence
"password manager! Thanks</p>" both matched. It now requires
`<password>`, `<token>`, `<secret>`, `<apiKey>`, `<privateKey>` … followed by a
value of six or more characters, excluding `${…}` references, Maven-encrypted
`{…}`, a *path* to a key, placeholder words and a value cut short with `...`.

**Maven (`pom.xml`, `*.pom`)**

- **FAIL** a `<repository>` whose `<url>` is `http://`. It is scoped to the
  repository block: the default Maven archetype writes
  `<url>http://maven.apache.org</url>` as a project *homepage*, and an unscoped
  rule would fail every generated POM. The 5 hits in 221 real poms are all
  Gradle's own `insecureProtocol*` test fixtures — true positives by content.
- **FAIL** `exec-maven-plugin` / antrun whose `<executable>` is `sh`, `bash`,
  `cmd`, `powershell`, `curl` or `wget`. The plugins themselves are ordinary
  (1 of 221) and only the executable decides.
- **WARN** the exec or antrun plugin being present · `system` scope.
- **No rule for `-SNAPSHOT`:** 176 of 221 real poms use one.

**Ant (`build.xml`, `build-*.xml`, `*-build.xml`)** — **FAIL** `<get>` over
`http://` · `<exec>` of a shell or downloader · `<sshexec>`/`<scp>` with a literal
`password=`; **WARN** any `<exec>`. This rests on **22** real files and measured
0 for every FAIL rule, so treat it as less calibrated than the Maven half.

**Result: 0 of 3362 real XML files fail** (previously 736 on DOCTYPE alone).
`pom_evil`/`safe.pom` and `build.xml`/`build-safe.xml` are the fixture pairs;
the basenames matter because the Maven and Ant rules are gated on them.

## Traversal and key material in the universal layer (L4)

`scan_universal_patterns()` runs on **every** file, so a loose rule here
quarantines repositories wholesale. Two of its rules did exactly that until they
were narrowed, and both now carry fixtures in each direction — neither had any
test coverage at all before.

| Rule | Real Makefiles | Real HTML | Real CMake |
|------|---------------|-----------|------------|
| old `CWE-22:path_traversal_pattern` | 27 of 88 (30%) | 254 of 388 (65%) | 33 of 1116 (3%) |
| **narrowed** | **0 of 88** | **0 of 388** | **0 of 1116** |

A literal `../` is a relative path, not an attack: the old rule was failing
`-I../include`, `VPATH = ../src` and `href="../commands"`. Traversal is now
reported only in the three contexts that actually indicate it, each a separate
finding:

- `CWE-22:path_traversal_encoded` — a percent-encoded dot-dot (the `%2e` code twice in a row, also
  double-encoded), or two dots next to an encoded slash or backslash (`%2f`, `%5c`). Encoding a
  dot-dot has no innocent reading.
- `CWE-22:path_traversal_to_sensitive_path` — traversal arriving at
  `/etc/passwd`, `~/.ssh`, `~/.aws`, `id_rsa`, `system32`, `/proc/self`.
- `CWE-22:path_traversal_composed_with_input` — traversal concatenated or
  interpolated with something else (a quoted parent-directory string plus a variable, a variable
  inside an f-string next to a parent-directory step, the same in PHP with the dot operator), which
  is the shape the vulnerability takes.

In the composed rule the quote **and** the slash are both required. Leaving
either optional makes an ellipsis (`"..."`) match, which is how an earlier cut
of this appeared to leave 14 hits on the HTML corpus.

Two arms were **measured out** of the composed rule rather than reasoned out. A
bare variable reference followed by a parent-directory step matched 21 of 1116 real CMake files and the
reverse order another 2:
joining a known path variable with `..` is ordinary path arithmetic
(CMake's current-source-directory variable, then `common.cmake` one level up), not traversal. The f-string and
template-literal arms keep the interpolated case that does matter, because they
require the format-string marker — and none of the ten attack forms in
`tests/fixtures/rules/traversal.txt` needed the arms that were dropped.

`CWE-321` now requires a real PEM header, `-----BEGIN … PRIVATE KEY-----`, and
a public certificate is reported without blocking:

- `CWE-321` (the private-key rule) — **FAIL**
- `crypto:public_certificate_embedded` — **WARN**; a certificate is the public
  half of the pair and is published by design, so it is not a leaked key.

The old rule matched the bare words `PRIVATE KEY`, `CERTIFICATE` and
`BEGIN RSA`, so prose such as "store the PRIVATE KEY in an HSM" failed the
repository.

**The header alone is still not enough — a key has a body.** Narrowing to a PEM
header was itself too loose, and the XML corpus showed it. The shared-mime-info
database carries a `magic=` attribute holding the armor header line of a PGP private key block: a file-type
*signature*, describing how to recognise a key file rather than containing one.
npm's configuration reference does the same with a placeholder body,
`key="-----BEGIN PRIVATE KEY-----\nXXXX\nXXXX\n-----END PRIVATE KEY-----"`.
`CWE-321` therefore requires the header followed, within five lines, by a run of
60 or more base64 characters — 64 per line in PEM, 70 in OpenSSH. Folding those
lines together is also what lets it see a key held on one line as a JSON string
(where the newlines are the two characters `\n`), and a PGP block whose armor
headers push the body down.

> **Correction.** An earlier version of this section, and two commit messages,
> said the three HTML files that failed this rule "genuinely embed a private key
> in an example TLS config" and were true positives. That was wrong: I had seen
> only that the header was present. All three are npm's documentation with an
> `XXXX` placeholder body. The body requirement is what removes them.

**After narrowing, 2 of 388 real HTML files fail**, both genuine `eval()` calls
in the bundled Go trace viewer; the whole 88-file Makefile corpus, the 3362-file
XML corpus and the 1116-file CMake corpus have no `CWE-321` finding at all.

### The credential rule's bracket bug

The universal rule (`password|passwd|pwd|secret|api_key|…` followed by `=` or `:` and a
quoted value) wrote its value class as `[^${"'\s]{4,}`. That is not "not whitespace": it is
the literal characters `$ { " ' \` **and the letter `s`**. Four sites had the slip — this
rule, `scan_yaml`, the JSON branch and the document branch — and each is now `[:space:]`.

What fixing it changed, measured on 100,052 real source, doc and test files:

| Site | Buggy | Fixed | Why |
|------|------:|------:|-----|
| Universal rule | 66 files | 122 | **73 newly flagged** (values with an "s" were invisible) and **17 no longer** (see below) |
| `scan_yaml` | 262 of 3328 | 235 | **fewer**: the class did not exclude whitespace, so `password:` followed by trailing spaces counted as a value |
| JSON branch | 9 of 2252 | 12 | |

The 17 it no longer flags are false positives: string *concatenation* such as
`"password: " + providedPassword`, which the whitespace-permissive class read as a quoted
value. The 73 it newly flags are overwhelmingly **test stand-ins** —
`"password"`, `"keystorepassword"`, `"secret"`, `"somepassword"` — 51 of the 73 under a
test directory and most of the rest documentation snippets and dev configs. The bug had
been hiding placeholder false positives as well as real secrets, by accident, depending on
whether the value happened to contain an "s". **No placeholder exclusion was added**, on
purpose: a password variable set to the word `password` is exactly the weak default credential that
generated code ships, so excluding it would build a deliberate blind spot where there had
been an accidental one. Values like `admin-password` were already failing, so the fix makes
the rule consistent rather than stricter. Test fixtures are what `.transit-allow.json` is for.

> **Still weak, and not part of this fix.** With the bracket repaired the rule still misses
> the most common real spellings, because the keyword must be followed *directly* by `=` or
> `:` and the match is case-sensitive: `DB_PASSWORD`, `API_KEY`, `SECRET_KEY`, `secret_key`,
> `app.secret_key` and `db_pass` are all **not matched**. `app.secret_key = "…"` is probably
> the most common hardcoded secret in generated Flask code. Widening this will move false
> positives substantially and needs its own calibration; the known-format rule below is
> unaffected and covers provider-issued tokens independently. Separately, the YAML rule's
> bare `key:` still flags about 7% of real YAML files.

### Known credential formats

Providers issue tokens with a fixed, distinctive shape: a literal prefix plus a
body of known length and alphabet. Matching the **shape** is a different and much
a more precise check than matching a *name* such as `password`, and it works in any
file type, quoted or not — `export GITHUB_TOKEN=ghp_…`, a TOML value, a URL, a
comment. The per-type credential rules cannot do that: they expect `key = "value"`,
so an unquoted value in a Makefile, a `.properties` file, a CMake `set()` or an HTML
attribute is invisible to them, and the same gap had to be patched separately in
`scan_makefile`, `scan_cmake`, `scan_html` and `scan_gradle`.

`CWE-798:known_credential_format_<provider>` is **FAIL** for: AWS access key ids and
secret keys (`AKIA…`, `aws_secret_access_key`), GitHub (`ghp_`/`gho_`/`ghu_`/`ghs_`/
`ghr_` and `github_pat_`), GitLab `glpat-`, Stripe live keys (`sk_live_`/`rk_live_` —
test keys are deliberately not matched), Slack `xox[bpars]-`, Google API keys
(`AIza…`) and OAuth tokens (`ya29.`), SendGrid `SG.`, npm `npm_`, PyPI `pypi-AgEIcHlw…`,
Hugging Face `hf_`, Anthropic `sk-ant-`, OpenAI `sk-proj-` and legacy `sk-`, Shopify
`shpat_`, and DigitalOcean `dop_v1_`. A **JWT** is a **WARN**: it is a signed token
and not necessarily a secret (Supabase's anon key is one and is public by design).

**This is deliberately not a generic `name = value` rule.** That was measured and
rejected: it fires on **34 of 800** real `.py` files (`token = tokens.pop(0)`),
because in a programming language `name = expr` is an expression. A fixed prefix and
length has no such reading. It is also why the existing universal credential rule
requires a quote.

**Calibration.** Over 100,052 files of source, docs and tests (gradle, spring-boot,
kafka, elasticsearch), the ~6,600 other real files collected here, and the host's
`/usr /opt /etc /var /mnt`: no false positive on a real file. The only matches were
AWS's own documentation key (18 times, removed by the `EXAMPLE` exclusion) and three
genuine Google API keys hardcoded in `gcloud` and `gsutil`. What the host *cannot*
test is recall — it holds almost no real tokens — so every provider has a positive
case in the test suite.

**Placeholders are excluded:** `EXAMPLE`, `SAMPLE`, `DUMMY`, `YOUR`, `REDACTED`,
`FAKE`, a run of six `x`, ten zeros, or ten of any one character, and the canonical
GitHub documentation token. Each pattern is bounded on both sides, so a token inside
a longer identifier or a base64 blob does not count. Binary files are skipped (`grep
-I`), which is a limit: a token inside an image is not seen. Jars are the exception: `scan_jar`
extracts a text view of the archive (text resources, class-file string constants) and runs this
same rule on it, through the shared `_known_cred_check`; so does `scan_office` on a document's text.

**Not matched, by design:** providers whose secrets are bare hex or base64 with no
prefix (Heroku, Mailgun, Twilio and the like). Nothing distinguishes them from a hash,
and a rule for them would be a guess.

**The tests build every token at run time.** `tests/run_tests.sh` assembles each one
from a context, a prefix and two halves of a body held in separate quoted strings, so
the file never contains a contiguous token. Two reasons: this pipeline run over its own
repository would otherwise flag its own test suite, and a secret scanner on the remote
may refuse a push containing provider-shaped strings. The near-miss file carries the
AWS example key, a placeholder body, a repeated character, the GitHub documentation
token, a Stripe *test* key, a git SHA, and a token embedded mid-identifier; the
exclusion, the word boundary and the repeated-character rule were each mutation-tested.

Cost: one extra `grep` per file — about **9%** on the 1116-file CMake corpus (69.1 s
against 63.3 s) — because a single alternation decides whether any provider is present
before each is named.

### grep_check must pass its pattern after `-e`

A third silent-inert-rule bug, found while writing the PEM rule and now linted
alongside the other two. A pattern beginning with a dash —
`-----BEGIN RSA PRIVATE KEY-----` — is parsed by grep as options, so grep exits
2 with "unrecognized option". `if` reads 2 as false, so the rule never fires
and never complains. `-e` ends the ambiguity.

## Reports and console output must not trust the repository

### HTML report

Everything the HTML report prints about a file comes from the repository being scanned. A
file can be *named* `<img src=x onerror=…>`, and a finding message can carry text from inside
a file or an archive entry (`scan_jar` names the offending entry). The report used to write
both unescaped, so opening it to review a hostile repository could run that repository's
script in the reviewer's browser. `_html_esc` now escapes `& < > " '` in every path, message
and the scan directory, into a variable rather than through `$(…)` because it runs once per
file. `shopt -u patsub_replacement` is required inside it: on bash 5.2 an `&` in a
replacement string means "the matched text", which would make `&amp;` expand to itself.
The JSON report was never affected (it is built with Python's `json`).
`tests/run_tests.sh` (Layer D) scans a repository containing a file with that name and a jar
with a `<script>` entry name, and asserts the report shows both escaped; the escaping order
(`&` first) and each character were mutation-tested.

### Console output

The same text reaches the terminal, through two separate holes that were found one after the other.
The helpers (`info`, `warn`, `ok`, `fail`, `fail_f`) used `echo -e`, which expands a **literal**
`\033` in a file or archive-entry name into a real escape byte; they now print through
`printf '%s'`. That fix was **incomplete**, and the test written for it only used the literal
form: a name that really **contains** the ESC byte is printed raw by `%s`, so a file called
`$'raw\033]0;pwned\007.txt'` still retitled the terminal. The helpers now replace every control
byte (`[[:cntrl:]]`, which also stops a CR overwriting the line) in `_san` before printing, and
`ai_transit.sh` filters the findings summary it prints through `jq` the same way (`jq -r` decodes
the JSON's `\u001b` back into a raw byte). Two Layer D tests cover the two forms and a lint
(`scan_pipeline.sh never passes $* through echo -e`) keeps `echo -e` from coming back. `fetch_repo.sh`,
`docker-run.sh` and the `prepare_*`/`verify_*` scripts still use `echo -e`, but only on constant text
and on values the operator supplies, never on a name taken from the scanned repository.

## Files no scanner understands fail

`scan_unknown()` is where a file lands when it has neither a routed extension or name nor a shebang for python, ruby, node, php,
PowerShell or a shell (the shebang is read first: an extensionless `entrypoint` starting `#!/usr/bin/env python3` is routed to
`scan_python()` and is scanned). It then runs the MIME check (`application/x-executable`, `x-sharedlib` and `x-dosexec` are a FAIL,
`binary:unexpected_executable_mime`) and **a file that survives it is a FAIL, never a PASS**:
`unscanned:no_scanner_for_this_file_type`, HIGH, recorded with `record_fail_hard`. Reason: a file no scanner understands is a file
nobody examined, and "examined by nobody" must not read as clean. Before this, such a file was recorded PASS: `.toml`, `.svg`, `.css`,
`.lua`, `.pl`, `.swift`, `.ipynb`, `.env`, `LICENSE`, `.gitignore`, images, fonts, databases, model files (`.pkl`, `.pt`), bytecode and
every container that is not opened (`.whl`, `.apk`, `.deb`, `.7z`). Hostile Lua, Perl, Swift, an SVG with a script, a systemd unit and
an extensionless Perl script all passed with nothing flagged; only a credential in a TOML file was caught (by the universal rule).
`docs/unscanned_file_types.md` lists the types.

- **No exemptions, and nothing lowers it**: neither the repository's own `.transit-allow.json` (the scanned repository controls it)
  nor `--min-severity` (`record_fail_hard`, as for `engine:` findings). `--report-only` still observes without blocking, as for any FAIL.
- **One exception**: the pipeline's own input, the root `.transitignore` (`is_control_file`), which the pipeline parses and reports
  (`transitignore:exclusions_applied`). The root `.transit-allow.json` and `.manifest_sha256.txt` are JSON and text and are scanned.
- **What it does not reach, stated**: files that never get this far. Files matched by `.transitignore`, files under the pruned
  directories (`node_modules`, `vendor`, `build`, `dist`, `target`, `.venv`, `.git`, ...) and, in diff mode, files that did not change
  are not classified, so they do not fail as unscanned (the native-executable sweep still reads them). A repository can therefore
  still exclude a file from this rule with `.transitignore`; that is a different decision (see "Allowlist and exclusions").
- **Cost**: one finding per file. The bash engine pays 60 to 90 ms per FAIL finding, so a repository with thousands of unscanned files
  (an image folder) takes minutes there and seconds with `TRANSIT_ENGINE=python`.
- **Calibration**: the 26 golden reports are unchanged but one: the rules corpus gains four FAILs (`office_gettext.pot`,
  `office_graphviz.dot`, `office_plain.doc`, `pgp_private.asc`: text that an office-looking name once sent here, and a key file), 324 to
  328 failing files. On this host 39% of 171,428 real files have no per-type scanner. Layer O of the suite (both engines, mutation-tested:
  PASS again, `record_fail` instead of `record_fail_hard`, no control-file exception) pins it.

## The project scans clean under its own rules

The pipeline reads its own sources like any repository, and a rule definition holds what it detects: a pattern for a download piped into
a shell contains the words of one, and so did the documents that explained it. A scan of this repository (the grep rules, gitleaks,
semgrep) used to FAIL on `scan_pipeline.sh` for that reason alone. `tests/selfmatch.py` (Layer F, four assertions, each seen red) applies
the engine's FAIL-level grep rules (read from the tables of `transit/scan_lang.py`, with the engine's grep flags) and the default
gitleaks AWS-key and semgrep PGP-block expressions to the 31 project sources, drops the hits `.transit-allow.json` covers (same rule
token and path as the engine reads it), and exits 1 on the rest.

Three ways to keep a source clean, in this order:

1. **Describe, do not quote**, in a comment or a document: "a download piped into a shell", "the armor header line of a PGP private key
   block", "AWS's documentation key, the one that ends in EXAMPLE". A document that needs a credential fixture writes it with the keyword
   as a `printf` argument, so the file it creates is byte for byte the same.
2. **A rule pattern gets one bracketed character in every literal run.** In an ERE a bracket holding one letter is that letter, so
   `%2[e]%2[e]` is the regex of the sequence it detects while its own text no longer holds that sequence. The shell pattern and the
   Python table keep the same text, and the rule names and messages never change. This was checked for the six rules concerned on about
   70,000 crafted lines per rule (case, glue characters, single-character mutations, both locales) and on an 80-file scan under both
   engines: same matches, same reports.
3. **`.transit-allow.json`**, path-scoped and with a reason, for files that hold hostile text by nature: `tests/run_tests.sh` writes the
   fixtures. A scan reports those as `ALLOWED:` WARNs, not FAILs. (The engine needs no entry: `transit/core.py` and `transit/scan_docs.py`
   start every program through `_spawn`, see "Python engine".)

The pipeline ignores the repository's own `.gitleaks.toml`, `.gitleaksignore` and inline allow comments on purpose. A gitleaks or
semgrep finding does name its file (it is recorded like any other FAIL, as `gitleaks:<rule>:line<N>`), so `.transit-allow.json` can allow
it by rule id and path; only the two directory-level ones (`gitleaks:secrets_detected` and the overflow count) cannot be. This project
keeps those literals out of its sources instead, so that it needs no entry.

What stays a WARN, by design: the broad A02 heuristic matches rule names (the private-key rule's message and its own: 4 lines of
`scan_pipeline.sh`, 2 of `transit/scan_lang.py`, 2 of `transit/scan_docs.py`) and the wording of 12 test names in `tests/run_tests.sh`; the
IFS rule matches ordinary `while IFS= read -r` code (22 lines of `scan_pipeline.sh`, 3 of `tests/run_tests.sh`). Removing them would mean
renaming a rule or refining one, which is a calibrated rule change. Outside the guard's list, on purpose or not yet: `tests/fixtures`
(hostile files), the document build scripts (`build_*.py`) and `tests/conformance/conformance.py`, which quote rule text to explain it.

Adding a rule: put the bracket in its pattern, add a new source file to `SCOPE` in `tests/selfmatch.py`, run
`python3 -I tests/selfmatch.py`.

## selfcheck.py flags

```bash
python3 selfcheck.py [--bundle-dir DIR] [--output report] [--checksums file.json]
                     [--format pdf|json|both] [--only 11.1,11.3,11.5]
```

- `--format both` produces both `report.pdf` and `report.json`
- `--only 11.1,11.4` runs only the specified self-check checks
- `--write-manifest` regenerates `.bundle_manifest.sha256` and exits

**Manifest lifecycle:** `.bundle_manifest.sha256` is deliberately **not** tracked in
git (it would report "tampering" after every ordinary edit). Generate it at install
time, and after any intentional change to the bundle:

```bash
python3 selfcheck.py --write-manifest
```

## Adding or modifying a scan layer

1. Add a new function in `scan_pipeline.sh` following the `record_pass/warn/fail` pattern.
2. Call the function in `classify_file()` or the execution block near line 1350.
3. **Add fixtures and assertions** in `tests/`: one file that must trigger the rule and
   one similar-but-safe file that must not. Run the suite and confirm the new assertion
   fails before the rule exists, then passes after.
4. Update the `"standards"` array in `generate_report_json()`.
5. Update `INSTALL.md` (§5 tool section), `build_pdf_en.py` (`TOOL_CATALOG` list), and `build_pdf_en.py` summary table.
6. Add the slide to `FAMILIES` in `build_pdf_filetypes.py` (the suite fails if a routed extension or basename is missing from it), and the section to `build_doc_en.py` / `build_doc.py`.
7. Regenerate all PDFs and the Word documents.

### Bug classes that have already shipped — lint enforces each

The first six are the same kind of defect: a rule or a script that fails *silently*,
so nothing in a normal run shows it is broken. The seventh is a cost no ordinary run shows: a
pattern that is linear on every real file and quadratic on a hostile one. The eighth is the same
discipline applied to output rather than to rules.

- **Multi-character `IFS`.** `IFS=':::'` is a character *set*, silently identical to
  `IFS=':'`. This broke the allowlist and the semgrep result parser.
- **Top-level `local`.** Valid syntax, but aborts at runtime under `set -e`; `bash -n`
  cannot see it. It silently broke private-repo cloning.
- **A `RETURN` trap that defers expansion.** The trap is not scoped to the function
  that sets it, so it keeps firing as later functions return and dies on `set -u`.
- **`grep_check` without `-e`.** A pattern starting with a dash is parsed as options,
  grep exits 2, and `if` reads 2 as false: the rule never fires and never complains.
- **A backslash class inside a bracket expression.** GNU grep reads `\s`, `\w` and `\d`
  as shorthand classes only *outside* a bracket; inside one, `[^"\s]` is a negated set of
  the literal characters `\` and `s`. The universal credential rule had it, so it
  required four characters none of which was an "s" — it missed a password whose value contained an "s" (such as `sup3rs3cret`)
  while passing every test that used a value without one. Four sites. The lint skips
  comments and heredoc bodies, because a shell script can still embed Python, where
  `[\w.-]` is correct.
- **`find … | head -N`.** Under `set -o pipefail`, `head` exits early, `find` dies of
  SIGPIPE once its output exceeds one 4 KB write, the pipeline returns 141, and
  `set -e` aborts the scan with no verdict and no report. Eight short paths never
  trigger it; a few dozen realistic ones do (a monorepo with 30 requirements files
  reproduces it). `ai_transit.sh` clears stale sidecars and defaults a missing
  verdict to `FAIL`, so it failed *closed* — wrong, but not unsafe. Use
  `sed -n '1,Np'`, which reads its whole input.
- **An unbounded `[^>]*` or lazy `.*?` in a Python helper.** When the opener never closes,
  the pattern rescans to the end of the input for every opener, so a few MB of `<a<a<a…` runs for
  minutes (a 3 KB jar: 98 s; a flat ODF with 300,000 `<script:module `: over a minute). Bounding the
  class (`{0,4000}`) did not help. Use `[^<>]*`, `str.find`, or the linear `TAG` tokenizer. Linted on
  `transit/containers/jar.py` and `office.py`, which read files an attacker built to be slow.
- **`echo -e` on text from the repository.** File names, archive entry names and finding
  messages are attacker-controlled; `echo -e` expands a literal `\033` in them into a real escape
  byte. Print through `printf '%s'` after replacing control bytes (see "Reports and console output"
  above). Linted: `scan_pipeline.sh` may not pass `$*` through `echo -e`.

## Tests

```bash
./tests/run_tests.sh          # full suite (needs no scanning tools installed)
./tests/run_tests.sh -v       # show detail for failures
./tests/run_tests.sh rules    # only groups matching "rules"
```

The suite runs in degraded mode (grep-based rules only), which is how CI executes it.
Fixtures live in `tests/fixtures/`; `rules/` is a corpus where each file is crafted to
trigger — or deliberately not trigger — one rule. `safe_sql.py` is the regression guard
for a false positive that once flagged correct parameterised queries.

When adding a rule, add both a positive fixture and a negative one, then confirm the
new assertion **fails** before the rule exists. A test that has never been seen red
proves nothing.

**Conformance tooling for the Python engine** (`docs/python_port_thin_plan.md`, `docs/engine_contract.md`) lives in
`tests/conformance/` and is run by Layer I of the suite:

```bash
python3 tests/conformance/conformance.py check          # replay the cases, compare with golden/*.json (~80 s)
python3 tests/conformance/conformance.py check --engine python   # the same against scan_pipeline.py (~25 s)
python3 tests/conformance/conformance.py capture --case NAME   # re-record a golden file (only after a deliberate change)
python3 tests/conformance/check_schema.py               # reports conform to docs/report.schema.json + invariants
python3 tests/conformance/family_diff.py                # per-file status and rule ids, bash against Python, per scanner family
```

A golden file changes only when a report is meant to change: regenerate it in the same commit and say why.

**Scan scope.** The built-in exclusions (`build`, `dist`, `target`, `vendor`, `coverage`, `node_modules`, `.git`, …)
are matched against the path *below the scan root*, and only for directories. They used to match the whole path, so a
repository under `/srv/build/…` was pruned entirely and passed with nothing examined; Layer I pins this with a
hostile repository placed under such ancestors. `.transitignore` entries (files or directories) are anchored the same way.

## CI

`.github/workflows/ci.yml` — all six jobs block. `lint` (shellcheck, errors fatal · Python syntax · hadolint on the
Dockerfile, the pinned release with its digest checked) · `test` (suite, no tools) · `engine-conformance` (the Python
engine against all 26 golden reports, the schema and `family_diff.py`, on Python 3.10 to 3.13) · `test-with-tools`
(scanners installed at exact versions; the suite, then the live bash-against-Python differential and `family_diff.py`
with the real scanners) · `pins` (verify pinned tool versions resolve and match their SHA-256) · `docker` (build image,
assert non-root, smoke-test both fixtures with the bash engine and with `TRANSIT_ENGINE=python`, real tools in the
image). The workflow also runs weekly (default branch only) and cancels a superseded run of the same ref. Actions are
pinned to commit SHAs (`.github/dependabot.yml` keeps them current). Dependencies of the pinned packages, `apt`
packages, base image tags and the runner image still float, so a red run is usually this repository but not always.
`conformance.py check` hides host scanners the golden files were recorded without (a runner with ShellCheck would
otherwise change 12 cases); `diff` and `family_diff.py` deliberately use whatever is installed.

## Commit & push convention

Working branch: `claude/vigilant-carson-f8twy0` on `gaillotte/claude`.
Always push to this branch. Never push to `main` directly.

```bash
git add <files>
git commit -m "short imperative description"
git push -u origin claude/vigilant-carson-f8twy0
```
