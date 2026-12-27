# ReconForge: build prompt (Claude Code)

You are the builder. A second agent (Antigravity) reviews your work after each phase.

## Read first
README.md, docs/RECON_PLAYBOOK.md, docs/HUNTING_PLAYBOOK.md, scripts/recon/, core/, agents/, tools/, main.py and tests/. Treat ReconForgeDeepResearchPlan.md as background only: it was written without access to this repo. Code comments cite a CLAUDE.md that is not committed; read it if it exists locally.

## Owner goals
- Less traffic to targets and faster runs.
- Output: linked Obsidian notes (zettelkasten) and submission-ready drafts for HackerOne and Intigriti.
- Keep the six-agent chain (Scope Guard, Strategist, Recon, Hunter, Analyst, Reporter), with the backend still switchable between Claude API and Ollama.
- Runs on Linux VMs: Parrot, Kali and Arch/BlackArch.
- Fix and consolidate. Keep the design, merge duplicate paths, delete dead code. No rewrite.
- The owner has barely run the tool, so a clean first run matters.

## Rules
- Work on branch `tighten-recon`, one or more commits per phase. Do not push to main.
- Send scan traffic only to a local lab (see tests/e2e/). Never to a third-party host.
- Scope Guard stays a hard gate. Do not weaken it.
- Check every tool flag against the installed tool's `-h` output, not memory.
- 993 tests passed at commit 1ab0cc5. Keep the suite green and add a test for each fix.
- After each phase, update HANDOFF.md (what changed, how to verify, what is left) and stop for review.

## Findings to verify, then fix
From a read of commit 1ab0cc5. Confirm each before changing it.
1. The app gates only the root target. Phase scripts do not filter discovered hosts, URLs or redirects against out_of_scope.
2. scripts/recon/ sends no program headers or User-Agent, although the README says target-touching tools do. _lib.sh only warns when SCOPE_FILE is unset.
3. Rate limits are uneven: katana, feroxbuster and gobuster get none, and limits apply per tool and per host loop, not as one budget.
4. Phase 14 runs three overlapping nuclei passes with no dedupe, counts raw lines, and drops live hosts that have no detected tech whenever any host has it.
5. There are three execution paths: run_pipeline in main.py, the phase scripts, and tools/ used by the agents.
6. submissions/*.py writes generic reproduction steps and canned impact text, which can satisfy core/report_gate.py without real evidence.

## Phases
**0. Baseline.** Install on one VM distro, run the pipeline end to end against the local lab, and record wall time, requests per host (from lab server logs), finding count and every failure. Write docs/BASELINE.md.

**1. Safety.** Filter every host and URL through scope_guard before each active phase, including crawl and redirects. Fail closed: no scope file means no active phases. Send program headers from every target-touching tool.

**2. One engine.** Make the phase scripts, or one shared module that replaces them, the only way tools get executed. The web UI, terminal and agent chain all call it. List what you will delete and why in HANDOFF.md before deleting.

**3. Traffic and speed.**
- One request budget per program, default 10 req/s total; program policy can lower it.
- Dedupe hosts that serve identical responses; skip CDN edges for port scans.
- Run one nuclei pass with templates chosen by detected tech, plus a small baseline set for hosts with none.
- Incremental runs: only rescan what is new or changed.
- Run independent hosts in parallel within the shared budget.
- XSS, CRLF, SQLi and content discovery are off unless the operator enables them for that program.
- Back off automatically on repeated 429 or 403 responses.

**4. Reports.**
- One finding record per (template or class, host, endpoint), with evidence attached and reruns merged.
- Obsidian: one atomic note per host and per finding, YAML frontmatter, [[wikilinks]] to program, host and class, plus one run index listing only what is new or changed. Never overwrite the owner's edits.
- HackerOne and Intigriti drafts: reproduction steps and impact come from the captured request and response. If evidence is missing, mark the draft INCOMPLETE and make the gate fail.
- Redact secrets and tokens from notes and drafts.

**5. Agent chain.** Agents read deduped engine output, not raw tool dumps. Skip LLM calls when nothing is new. Keep the cost cap, and report tokens and cost per run.

**6. First run.** Add a `doctor` command that checks tools and versions on Parrot, Kali and Arch, and a short docs/QUICKSTART.md the owner can follow by hand.

## Done means
Measured on the same lab as the baseline:
- At least 50% fewer requests on a first run, and no lab vulnerability found in the baseline is lost.
- A rerun with no changes is at least 60% faster than the baseline and raises no new findings.
- Zero requests to the lab's out-of-scope hosts, proven by server logs.
If the lab is too small to measure any of these, extend it first.
