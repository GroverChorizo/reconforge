# REVIEW — Phase 1 (Safety) on `tighten-recon`

Reviewed commit: `5b07c01` (`Phase 1 (Safety): per-host scope gate + identity headers on the engine path`) against base `ad196ff`.
Reference docs: `HANDOFF.md`, `reconforge-claude-code-prompt.md`, `reconforge-antigravity-prompt.md`.

---

## Verification Summary

- **Full test suite:** `python -m pytest -q tests/` — **1045 passed** in 128.15s (0 failed, 0 skipped). Confirmed via `git diff ad196ff..5b07c01 --name-status` that no pre-existing test was deleted, skipped, or loosened (`tests/test_scope_dispatch.py` added with 15 new tests).
- **Local lab check (`127.0.0.1` only, no external traffic):** Ran pure-Python local HTTP lab servers (in-scope + out-of-scope loopback ports, with `302`/`307` redirects from in-scope to out-of-scope), executed `scope_guard.py`, `tools/registry.py`, `attack/*.py`, and ran `scripts/recon/_lib.sh`, `scripts/vuln/_lib.sh`, and `scripts/recon/05-http-probe.sh` under bash. Found multiple live scope bypasses and missing headers documented below. Full ProjectDiscovery-tool baseline (`docs/BASELINE.md`) remains unmeasured (no Docker / PD binaries / sudo on this host, as noted in `HANDOFF.md`).
- **Deletions check:** 0 files or functions deleted in Phase 1 (no broken callers).
- **Reports & Obsidian notes:** Untouched in Phase 1 (scheduled for Phase 4).

---

## Blockers

### B1. Wildcard-only programs break `httpx`, `nuclei`, and `gowitness` completely
- **Location:** `tools/registry.py:1057-1088` (`_primary_target`, `scope_refusal`), `agents/recon.py:72,102,180,236-243`
- **Problem:** For any wildcard-only program (e.g. `in_scope: [{"type": "wildcard", "value": "*.acme.com"}]`, without apex `acme.com`), `ReconAgent` derives `domain = "acme.com"` via `_domain_from_program()` and puts it in `DispatchContext.domain`. When `httpx`, `nuclei`, or `gowitness` (`_NO_ARGS_SCHEMA`, called with `args={}`) is dispatched, `scope_refusal()` falls back to `ctx.domain` (`"acme.com"`). Because wildcard rules do not match the apex, `scope_guard.check("acme.com", program)` returns `allowed=False` and `dispatch()` refuses all three DB-driven active tools **before** their handlers ever reach `_hosts_in_scope()` — even when the DB contains valid in-scope subdomains like `api.acme.com`.
- **How to reproduce:**
  ```python
  import sqlite3
  from db.migrations import runner as MIG
  from tools import registry as R

  conn = sqlite3.connect(":memory:")
  MIG.run_pending(conn)
  conn.execute("INSERT INTO subdomains(domain, subdomain, http_status) VALUES('acme.com', 'api.acme.com', 200)")
  prog = {"name": "acme", "platform": "intigriti", "platform_handle": "g",
          "in_scope": [{"type": "wildcard", "value": "*.acme.com"}]}
  ctx = R.DispatchContext(job_id="J", domain="acme.com", workdir="/tmp/rf", db=conn, program=prog)
  for tool in ("httpx", "nuclei", "gowitness"):
      r = R.dispatch(tool, {}, ctx)
      print(tool, r.ok, r.error, r.summary)
  # Actual: all three return ok=False error='out_of_scope' summary='scope refused: acme.com (no in_scope rule matched)'
  ```

### B2. Parameter-precedence mismatch allows bypassing `scope_refusal()` to hit out-of-scope hosts
- **Location:** `tools/registry.py:1057-1060` (`_primary_target`) vs `tools/registry.py:384` (`_run_adaptive`) and `tools/registry.py:150` (`_run_enum_file`, used by active tools `bbot` at line 564 and `shuffledns` at line 743)
- **Problem:** `_primary_target()` inspects `args` in the order `target` → `url` → `domain`, whereas `_run_adaptive()` reads `target` → `domain` → `url`, and `_run_enum_file()` reads `args["domain"]`. Supplying an in-scope value in the higher-precedence key (`url` or `target`) and an out-of-scope host in `domain` passes `scope_refusal()` and executes the active tool against the out-of-scope host.
- **How to reproduce:**
  ```python
  from tools import registry as R
  prog = {"name": "acme", "platform": "intigriti", "platform_handle": "g",
          "in_scope": [{"type": "domain", "value": "acme.com"}, {"type": "wildcard", "value": "*.acme.com"}],
          "out_of_scope": [{"type": "domain", "value": "careers.acme.com"}]}
  ctx = R.DispatchContext(job_id="J", domain="acme.com", workdir="/tmp/rf", program=prog)
  # With R.which / R.run_proc stubbed to capture cmd:
  R.dispatch("katana", {"url": "api.acme.com", "domain": "careers.acme.com"}, ctx)
  # Actual: passes scope_refusal (checks url='api.acme.com'), runs ['katana', '-u', 'careers.acme.com', ...]
  R.dispatch("bbot", {"target": "api.acme.com", "domain": "careers.acme.com"}, ctx)
  # Actual: passes scope_refusal (checks target='api.acme.com'), runs ['bbot', '-t', 'careers.acme.com', ...]
  ```
  `scope_refusal()` must validate **every** target-bearing argument present (or resolve target using a single shared helper used by both gate and handlers).

### B3. `scripts/recon/_lib.sh` and `scripts/vuln/_lib.sh` fail OPEN when `scope_guard` is not importable from `PWD`
- **Location:** `scripts/recon/_lib.sh:64-91`, `scripts/vuln/_lib.sh:37-49`
- **Problem:** Both `ensure_scope()` implementations run `python3 -c "import scope_guard"` without adding the repo root to `PYTHONPATH`. Running any script from a directory other than the repo root (including `cd scripts/recon && TARGET=... SCOPE_FILE=... ./master-pipeline.sh`, as documented in `scripts/recon/master-pipeline.sh:4`) causes `import scope_guard` to fail:
  - `scripts/recon/_lib.sh:89-91` falls into `else`, prints `WARN "no scope checker available — proceeding without verification"`, and **returns 0** (when `hacker-scoper` is not installed).
  - `scripts/vuln/_lib.sh:37-49` has **no `else` branch at all** and **silently returns 0** without even logging a warning.
- **How to reproduce:**
  ```bash
  (cd scripts/recon && TARGET=evil.com SCOPE_FILE=../../tests/fixtures/scope_minimal.json bash -c '. ./_lib.sh; ensure_scope'); echo "rc=$?"
  # Actual: [WARN][recon] no scope checker available — proceeding without verification; rc=0

  (cd scripts/vuln && TARGET=evil.com SCOPE_FILE=../../tests/fixtures/scope_minimal.json bash -c '. ./_lib.sh; ensure_scope'); echo "rc=$?"
  # Actual: (no output) rc=0
  ```

### B4. Active recon scripts (`01`–`20`) and `scripts/vuln/jwt.sh` never call `ensure_scope`
- **Location:** `scripts/recon/05-http-probe.sh:1-34`, `scripts/recon/06-crawl.sh:1-38`, `scripts/recon/08-content-discovery.sh`, `scripts/recon/14-vuln-scan.sh`, `scripts/recon/15-xss-targeted.sh`, `scripts/recon/16-crlf.sh`, `scripts/recon/17-sqli.sh`, `scripts/recon/18-screenshot.sh`, `scripts/recon/master-pipeline.sh:36-74`, `scripts/vuln/jwt.sh:1-56`
- **Problem:** Only `scripts/recon/00-scope-check.sh` calls `ensure_scope`. Running any active recon script directly with no `SCOPE_FILE`, or running `master-pipeline.sh` with `SKIP_PHASES=00`, bypasses `ensure_scope` entirely instead of failing closed (`exit 3`). In `scripts/vuln/`, every playbook calls `ensure_scope` except `scripts/vuln/jwt.sh`, which immediately runs active HTTP probes via `attack/jwt.py`.
- **How to reproduce:**
  ```bash
  TARGET=evil.com SCOPE_FILE="" RECONFORGE_OUTPUT_DIR=/tmp/rf-test bash scripts/recon/05-http-probe.sh; echo "rc=$?"
  # Actual: [ERR ][05-http-probe] httpx missing or no input host list; rc=4 (expected rc=3 scope refusal)
  ```

### B5. No redirect or crawl scope enforcement on any path (explicit Phase 1 requirement)
- **Location:** `tools/registry.py:258,274-289,321,364,608,765`; `scripts/recon/05-http-probe.sh:23`; `scripts/recon/06-crawl.sh:21`; `attack/ssrf.py:67` (and `attack/jwt.py:59`, `attack/massassign.py:55`, `attack/graphql.py:40`, `attack/race.py`, `attack/replay.py`)
- **Problem:** Phase 1 explicitly requires: *"Filter every host and URL through scope_guard before each active phase, including crawl and redirects."* None of the code enforces scope across redirects or crawls:
  1. `katana` (`tools/registry.py:608`, `scripts/recon/06-crawl.sh:21`) is invoked with no `-cs`/`-cos`/`-fs` exclusion flags. Katana's default `-fs rdn` crawls the entire root domain, so an in-scope host linking or redirecting to an explicitly `out_of_scope` sibling subdomain (e.g. `careers.acme.com`) will be crawled, and crawled URLs are never filtered through `scope_guard` before downstream phases.
  2. `scripts/recon/05-http-probe.sh:23` passes `-follow-redirects` (cross-host redirects) with no host/scope constraint; `tools/registry.py:274-289` (`_run_httpx`) writes any host present in `httpx` JSONL output back into `subdomains` and extracts signals without filtering through `_hosts_in_scope()`.
  3. `nuclei` (`tools/registry.py:488`) and `gowitness` (`tools/registry.py:364`) do not restrict cross-host redirects.
  4. `attack/*.py` uses default `urllib.request.urlopen()`, which automatically follows `301`/`302`/`303` redirects to arbitrary out-of-scope hosts with no `scope_guard` check.
- **How to reproduce (local lab on `127.0.0.1`):**
  Start two local `http.server` instances on `127.0.0.1` (`in_port` returning `302 Location: http://127.0.0.1:<oos_port>/leaked`, and `oos_port` logging requests), then call:
  ```python
  from attack import ssrf
  ssrf.run(f"http://127.0.0.1:{in_port}/redir", {"interactsh_url": "oast.invalid", "candidate_params": ["url"]})
  # Actual server logs: in_port received 1 request; oos_port received 1 request (GET /leaked) — redirect escaped scope.
  ```

### B6. `scope_guard.py` does not normalize rule `value`s — `out_of_scope` URL/port rules are bypassed and `tests/e2e/scope_local_lab.json` rejects itself
- **Location:** `scope_guard.py:94-110` (`_normalize_host`), `scope_guard.py:135-138` (`_match_domain`), `scope_guard.py:168-174` (`_matches`), `tests/e2e/scope_local_lab.json:8-11`
- **Problem:** `scope_guard.check()` normalizes the target (stripping scheme and `:port`), but `_match_domain(host, ev)` compares the normalized host against the raw, unnormalized entry value `ev`.
  - Any `out_of_scope` entry containing a scheme (`{"type": "url", "value": "https://careers.acme.com"}`) or port (`{"type": "domain", "value": "billing.acme.com:8443"}`) fails to match `careers.acme.com` / `billing.acme.com`, falls through to `in_scope: *.acme.com`, and returns **`allowed=True`**.
  - `tests/e2e/scope_local_lab.json` declares `in_scope` values `"localhost:3000"` and `"127.0.0.1:3000"`, which fail to match `"localhost:3000"`, `"http://localhost:3000"`, `"127.0.0.1:3000"`, and `"http://127.0.0.1:3000"` (`allowed=False`), breaking local-lab runs.
- **How to reproduce:**
  ```python
  import scope_guard
  lab = scope_guard.load_program("tests/e2e/scope_local_lab.json")
  print(scope_guard.check("http://127.0.0.1:3000", lab)["allowed"])
  # Actual: False

  prog = {
      "in_scope": [{"type": "wildcard", "value": "*.acme.com"}],
      "out_of_scope": [{"type": "url", "value": "https://careers.acme.com"},
                       {"type": "domain", "value": "billing.acme.com:8443"}],
  }
  print(scope_guard.check("https://careers.acme.com/jobs", prog)["allowed"])
  print(scope_guard.check("https://billing.acme.com:8443", prog)["allowed"])
  # Actual: True, True (both out_of_scope rules silently bypassed)
  ```

---

## Majors

### M1. `scope_refusal()` fails open when target is empty
- **Location:** `tools/registry.py:1080-1082`
- **Problem:** `host = _primary_target(args, ctx)` followed by `if not host: return None` allows an active tool dispatched with empty `args` and `ctx.domain == ""` to pass `scope_refusal()` instead of failing closed.
- **How to reproduce:**
  ```python
  from tools import registry as R
  prog = {"in_scope": [{"type": "domain", "value": "acme.com"}]}
  ctx = R.DispatchContext(job_id="J", domain="", workdir="/tmp/rf", program=prog)
  print(R.scope_refusal(R.REGISTRY["httpx"], {}, ctx))
  # Actual: None (allowed)
  ```

### M2. `secretfinder` is misclassified as `passive` and bypasses `scope_refusal()`
- **Location:** `tools/registry.py:938-944`
- **Problem:** `secretfinder` runs `SecretFinder -i $TARGET$ -o cli`, which fetches `$TARGET$` over HTTP directly from the target host, yet its `safety_class` is `"passive"`. As a result, `scope_refusal()` exempts it even when `ctx.program` is `None` or the URL is explicitly out of scope.
- **How to reproduce:**
  ```python
  from tools import registry as R
  ctx = R.DispatchContext(job_id="J", domain="acme.com", workdir="/tmp/rf", program=None)
  # With R.which / R.run_proc stubbed:
  r = R.dispatch("secretfinder", {"target": "https://careers.acme.com/app.js"}, ctx)
  # Actual: ok=True, runs ['SecretFinder', '-i', 'https://careers.acme.com/app.js', '-o', 'cli']
  ```

### M3. Program identity headers missing from almost all target-touching tools, and `_header_args()` drops custom program headers
- **Location:** `tools/registry.py:364` (`_run_gowitness`), `tools/registry.py:387` (`_run_adaptive`), `tools/registry.py:678` (`mantra`), `tools/registry.py:890` (`sqlmap`), `tools/registry.py:1102-1119` (`_header_args`); `main.py:1662-1676,1796,1900`; `scripts/recon/*.sh`; `scripts/vuln/*.sh`; `attack/*.py`
- **Problem:**
  1. Only `httpx` and `nuclei` receive `-H` headers in `tools/registry.py`. Even tools installed locally per `HANDOFF.md` (`ffuf`, `gobuster`, `wafw00f`, `nikto`, `sqlmap`) plus `curl` in `scripts/vuln/*.sh` and Python `urllib` in `attack/*.py` send no program headers. Live local-lab logs for `attack/graphql.py` and `attack/ssrf.py` confirmed only default `User-Agent: Python-urllib/3.12` was sent.
  2. `_header_args()` only queries `scope_guard.platform_headers()`, ignoring custom program headers (`program_headers` / `program.get("headers")`) and `platform_identities` that `main._program_headers()` honors.
  3. `mantra` (`tools/registry.py:678`) hardcodes `-ua ReconForge` and `sqlmap` (`tools/registry.py:890`) hardcodes `--random-agent`, overriding program User-Agent headers.
- **How to reproduce:**
  Inspect the command built by `R.dispatch("gowitness", {}, ctx)` or `R.dispatch("katana", {"target": "https://api.acme.com"}, ctx)` with `INTIGRITI` program (`platform_handle="grover"`) — neither command contains `X-Intigriti-Username: grover`. Run `attack.graphql.run("http://127.0.0.1:<port>/graphql", {"alias_n": 1})` against a logging local HTTP server and inspect `self.headers` — only `User-Agent: Python-urllib/3.12` is present.

### M4. Remaining execution paths still probe out-of-scope discovered hosts (`main.py`, `dnsx`)
- **Location:** `main.py:1746-1940` (`_run_httpx`, `_run_gowitness`, `_run_nuclei`, `_run_nikto`), `tools/registry.py:197-218` (`_run_dnsx`)
- **Problem:** `main.py`'s `_run_httpx`, `_run_gowitness`, `_run_nuclei`, and `_run_nikto` read discovered subdomains straight from SQLite without filtering out `out_of_scope` entries (`HANDOFF.md` noted `_run_httpx`/`_run_nuclei` as deferred to Phase 2, and did not mention `_run_gowitness` or `_run_nikto`). In `tools/registry.py`, `_run_dnsx` also writes out-of-scope subdomains (`careers.acme.com`) into `dnsx_input.txt` without filtering.
- **How to reproduce:**
  Seed `subdomains` with `('acme.com', 'api.acme.com')` and `('acme.com', 'careers.acme.com')`, call `R.dispatch("dnsx", {}, ctx)` with `INTIGRITI` program (where `careers.acme.com` is `out_of_scope`), and read `dnsx_input.txt`:
  - Actual: `['api.acme.com', 'careers.acme.com']`.

### M5. Phase 0 baseline (`docs/BASELINE.md`) remains unmeasured
- **Location:** `HANDOFF.md:9-27` (`docs/BASELINE.md` absent)
- **Problem:** Understandably blocked for Docker/PD binaries due to environment constraints, and accurately disclosed in `HANDOFF.md`. However, until a real baseline is recorded on a VM with the lab running, none of the prompt's quantitative done criteria (≥50% fewer requests, ≥60% faster rerun, zero out-of-scope server hits across full recon) can be verified. In the meantime, pure-Python local HTTP server tests (no Docker/sudo needed) should be added to verify headers, redirect refusal, and zero out-of-scope hits on Python-level HTTP paths.
- **How to reproduce:** `Test-Path docs/BASELINE.md` returns `False`.

---

## Minors

### m1. Pre-existing `TypeError` in `_run_adaptive()` masked by loose test assertion
- **Location:** `tools/registry.py:381-383`, `tests/test_scope_dispatch.py:88-93`
- **Problem:** When an adaptive binary is missing, `_run_adaptive()` calls `ToolResult(spec.name, False, f"{spec.name}: binary not found", error="missing", summary=f"{spec.name} not installed")`, passing `summary` both positionally (3rd arg) and by keyword. This raises `TypeError: ToolResult.__init__() got multiple values for argument 'summary'`, which `dispatch()` catches as `error="TypeError: ..."`. `test_in_scope_wildcard_host_passes_gate` only asserts `r.error != "out_of_scope"` and `r.error != "scope_unloaded"`, masking the crash.
- **How to reproduce:**
  ```python
  from tools import registry as R
  from tests.test_scope_dispatch import INTIGRITI, _ctx
  r = R.dispatch("graphw00f", {"target": "api.acme.com"}, _ctx(INTIGRITI))
  print(r.error)
  # Actual: TypeError: ToolResult.__init__() got multiple values for argument 'summary'
  ```

### m2. `_run_adaptive()` only substitutes `$TARGET$`, leaving `$OUTPUT$` and other placeholders literal
- **Location:** `tools/registry.py:387`
- **Problem:** `build_cmd(spec.cmd_template, {"$TARGET$": target})` never substitutes `$OUTPUT$`, `$DOMAIN$`, `$THREADS$`, `$WORDLIST$`, or `$INPUT_FILE$`, so dispatching `katana` produces `['katana', '-u', 'https://api.acme.com', '-o', '$OUTPUT$', '-d', '3', '-jc', '-silent']` and `swagger_jacker` keeps literal `$DOMAIN$`.
- **How to reproduce:** Stub `R.which`/`R.run_proc`, call `R.dispatch("katana", {"target": "https://api.acme.com"}, _ctx(INTIGRITI))`, and inspect the captured argv.

### m3. `scripts/recon/_lib.sh:75` uses substring `grep` on JSON output
- **Location:** `scripts/recon/_lib.sh:75`
- **Problem:** `echo "$result" | grep -q '"allowed": *true'` can false-positive if a rule value or notes field contains that literal substring. Using Python's exit status directly (`sys.exit(0 if r.get('allowed') else 1)`, as `scripts/vuln/_lib.sh:42` already does) is safer.
- **How to reproduce:** Inspect `scripts/recon/_lib.sh:66-76`.

---

## Verdict

**pass (after follow-up fixes)** — *originally `fix first`; updated after applying and verifying fixes for B1–B6, M1–M4, and m1–m3 at operator request.*

### Post-Fix Verification
- **Full test suite:** `python -m pytest -q tests/` — **1056 passed** in 159.78s (1045 prior + 11 new regression & live loopback local-lab tests in `tests/test_scope_dispatch.py`, 0 failed, 0 skipped).
- **Kali WSL shell verification:** `bash -n` syntax check passed on all 16 modified shell scripts; verified `rc=3` fail-closed from subdirectories (`scripts/recon/`, `scripts/vuln/`), `rc=3` when `SCOPE_FILE` is unset on `05-http-probe.sh` and `vuln/jwt.sh`, and confirmed `filter_scope_file` + `program_header_args` drop out-of-scope URLs and emit `-H` identity headers.
- **Live loopback local-lab check (`127.0.0.1` only):** Verified `attack.ssrf.run()` delivers the program identity header (`X-Intigriti-Username`) to the in-scope server and sends **0 requests** to the out-of-scope server on both direct targeting and `302` cross-host redirects.
- **Remaining item:** **M5** — full Phase 0 VM baseline (`docs/BASELINE.md`) with ProjectDiscovery binaries / Juice Shop lab remains owed once the lab environment is standing.
