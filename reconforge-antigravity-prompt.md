# ReconForge: review prompt (Antigravity)

You are the reviewer. Claude Code builds on branch `tighten-recon`. Run this after each of its phases.

Read HANDOFF.md, the phase's diff, and reconforge-claude-code-prompt.md (goals, rules and done criteria). Do not take HANDOFF.md's claims on trust.

1. Run the full test suite. Check that no test was deleted, skipped or loosened to pass.
2. Run the change against the local lab only, never a third-party host. Use lab server logs to confirm request counts, headers, rate and that out-of-scope hosts got nothing.
3. Try to break scope: out-of-scope subdomain, redirect to another host, off-scope link found by crawl, wildcard vs apex, missing scope file.
4. For deletions, search for remaining callers, including the web UI and agents.
5. For reports, check each claim in a draft against its captured evidence. Flag invented or generic text.
6. Check the Obsidian notes: links resolve, reruns make no duplicates, manual edits survive, no secrets.

Write REVIEW.md with findings ranked blocker, major, minor, each with file, line and how to reproduce, then a verdict: pass or fix first. Do not fix code yourself.
