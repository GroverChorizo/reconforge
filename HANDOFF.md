# HANDOFF — tighten-recon

Builder: Claude Code. Reviewer: Antigravity (see `reconforge-antigravity-prompt.md`).
Branch base: `ad196ff` (merged `feat/methodology-workspaces`, 1030 tests green).
Do not trust the claims below — verify each against the diff and a test run.

---

## Phase 0 — Baseline — DEFERRED (environment-blocked)

The baseline requires a real end-to-end pipeline run against a local lab and
recorded metrics (`docs/BASELINE.md`). It is **not done** because this machine
cannot stand up the lab, and the doctrine forbids fabricating the numbers:

- **No Docker** (Windows host or Kali WSL; service inactive) → the Juice Shop
  lab in `tests/e2e/smoke_parrot.md` can't run.
- **Core recon tools missing** in the Kali WSL (no `subfinder`, `dnsx`,
  projectdiscovery `httpx`, `nuclei`, `katana`, `gau`, `feroxbuster`, `anew`,
  `gf`, `qsreplace`, nuclei-templates, resolvers). Present: `amass`, `ffuf`,
  `gobuster`, `nmap`, `masscan`, `whatweb`, `wafw00f`, `nikto`, `sqlmap`.
- **`sudo` is password-gated** → can't `apt install` the tools or Docker.

Operator decision (2026-12-27): proceed with the code-only phases now; run the
measured baseline and all done-criteria metrics once the lab is standing. Every
"≥50% fewer requests / ≥60% faster rerun / zero out-of-scope traffic" criterion
in the build prompt therefore remains **unmeasured** and is owed before Phase 1+
can be signed off against the lab.

---

## Findings re-confirmed against the merged code (not 1ab0cc5)

- **#1 (scope gates only the root): CONFIRMED, two paths.**
  - Agent path: `core/pipeline.py:100` runs ScopeGuard once on the root target;
    `agents/recon.py` then dispatches tools against *discovered* hosts
    (`_adaptive_target`, `{"target": ...}`) through a `DispatchContext` that
    carried no program — `tools/registry.dispatch` did zero per-host checking
    despite its docstring.
  - Main path: `main.py` `submit_domain`/`_scope_gate` gate each *submitted*
    target fail-closed, but `_run_httpx`/`_run_nuclei` probe discovered
    subdomains straight from the DB with no out-of-scope filter.
- **#2 (no program headers; `_lib.sh` only warns): CONFIRMED, partially.**
  - `main.py` already injects headers at runtime via `_opsec_flags` (httpx /
    nuclei, verified `-H`) and `_program_headers`. **The agent/registry path
    sent no headers at all.**
  - `scripts/recon/_lib.sh` and `scripts/vuln/_lib.sh` `ensure_scope` only
    *warned* and returned 0 when `SCOPE_FILE` was unset — not fail-closed.

---

## Phase 1 — Safety — DONE (code paths with unit tests)

### What changed

**`tools/registry.py` (agent/engine path — the one Phase 2 will unify on):**
- `DispatchContext.program` field added (program scope dict; `None`-safe).
- New `scope_refusal(spec, args, ctx)` gate, called in `dispatch()` *before* the
  handler. Applies only to active safety classes
  (`low_active`/`mod_active`/`intrusive`); passive/disabled tools are exempt
  (they never touch the target). It **fails closed** (active tool + no program →
  refused, `error="scope_unloaded"`) and re-checks the target host via
  `scope_guard.check` (`error="out_of_scope"`). Out-of-scope beats in-scope
  wildcard; wildcard does not cover the apex — inherited from `scope_guard`.
- `_hosts_in_scope()` filters the DB-driven host lists in `_run_httpx`,
  `_run_nuclei`, `_run_gowitness` so discovered out-of-scope hosts are dropped
  before probing (no program → keep none).
- `_header_args()` returns `["-H", "Key: Value", …]` appended at run time to
  httpx + nuclei commands — **mirrors `main._opsec_flags`** (verified `-H`
  syntax), so `cmd_template`s stay clean and in lockstep with
  `main._DEFAULT_TOOLS` (the `test_tools_cloud` drift guard stays green).

**`agents/recon.py`:** both `DispatchContext(...)` constructions now pass
`program=ctx.program` (adaptive + legacy paths) so the gate has scope to act on.

**`scripts/recon/_lib.sh`, `scripts/vuln/_lib.sh`:** `ensure_scope` now **fails
closed** (exit 3) when `SCOPE_FILE` is unset/missing. Stale doc comments +
`scripts/recon/README.md` updated. (`scripts/c2/_lib.sh` deliberately untouched
— its guard is inverted: it refuses C2 *against* your bounty scope.)

### Tests

`tests/test_scope_dispatch.py` (15 new): fail-closed (active tool, no/empty
scope), passive-tool exemption, out-of-scope target refused, out-of-scope beats
wildcard, apex-not-in-wildcard, in-scope host passes, host-list filtering,
header rendering (intigriti/h1/none), templates-stay-clean, and an end-to-end
nuclei dispatch (monkeypatched `which`/`run_proc`) asserting both the scope
filter and the `-H` header reach the built command.

**Full suite: 1045 passed** (1030 + 15), run with `pytest -n 4`. No test was
deleted, skipped, or loosened. The pre-existing dispatch tests still pass: the
nuclei-with-no-program case now returns a *scope* refusal (not the old mode-gate
message it asserts against), and all legacy-recon tests monkeypatch `dispatch`
so the new gate is exercised only by the new tests and in-scope fixtures.

### How to verify
```
pytest -q -n 4 tests/                       # 1045 passed
pytest -q tests/test_scope_dispatch.py      # the Phase 1 unit tests
pytest -q tests/test_tools_cloud.py         # drift guard still green
```

### Deferred (conscious, not omissions)
- **Headers for katana + the adaptive-tool set** (ffuf, feroxbuster, dalfox,
  x8, arjun, graphw00f, …): not threaded. Each tool's header flag must be
  confirmed against the installed binary's `-h` first (build-prompt rule), and
  the tools aren't installed here. `main._opsec_flags` only covers httpx/nuclei
  for the same reason — matched intentionally.
- **Per-host scope wiring inside the standalone bash phase scripts** (05–20):
  only `ensure_scope` fail-closed landed. Phases 01–20 still don't re-check each
  discovered host, and the scripts still send no `-H`. Deferred to **Phase 2
  (one engine)** on purpose — retrofitting ~10 scripts that are slated for
  consolidation would be wasted work and needs the tool-flag verification above.
- **Main-path host-list filtering** (`main._run_httpx`/`_run_nuclei`): same
  discovered-host gap as the agent path, left for Phase 2 to fix once on the
  shared engine rather than patched twice.

---

## Next: Phase 2 — One engine
Make one module the only way tools execute (web UI + terminal + agent chain),
then move the per-host scope filter and header injection there once, deleting
the duplicated main-path / script-path logic. List deletions here before making
them.
