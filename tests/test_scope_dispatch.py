"""Phase 1 (Safety): scope re-check + identity headers at tool dispatch.

Confirms the fix for the two findings this phase targets:

  #1  The app gated only the root target. ``dispatch`` now re-checks every
      active tool's target host against program scope — including hosts
      discovered mid-run — and fails closed when no scope is loaded.
  #2  Target-touching tools sent no program headers. ``_header_args`` now
      renders the platform identity header into the HTTP tools' command.

Passive tools (CT logs, archives, resolvers) never reach the target and are
never gated here. The gate returns before the handler, so these tests need no
installed binaries.
"""
from __future__ import annotations

import sqlite3

import pytest

from db.migrations import runner as MIG
from tools import registry as R


# ── fixtures ───────────────────────────────────────────────────────
INTIGRITI = {
    "name": "acme",
    "platform": "intigriti",
    "platform_handle": "grover",
    "in_scope": [
        {"type": "domain", "value": "acme.com"},
        {"type": "wildcard", "value": "*.acme.com"},
    ],
    "out_of_scope": [
        {"type": "domain", "value": "careers.acme.com"},
    ],
}


def _ctx(program=None, domain="acme.com", tmp="/tmp/x", db=None):
    return R.DispatchContext(job_id="J", domain=domain, workdir=tmp,
                             program=program, db=db)


@pytest.fixture
def migrated_db(tmp_path):
    conn = sqlite3.connect(str(tmp_path / "t.db"))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    MIG.run_pending(conn)
    yield conn
    conn.close()


# ── fail-closed: active tool, no scope loaded ──────────────────────
class TestFailClosed:

    def test_active_tool_refused_without_program(self):
        r = R.dispatch("nuclei", {"domain": "acme.com"}, _ctx(program=None))
        assert r.ok is False
        assert r.error == "scope_unloaded"

    def test_active_tool_refused_with_empty_scope(self):
        r = R.dispatch("katana", {"target": "acme.com"}, _ctx(program={"in_scope": []}))
        assert r.ok is False
        assert r.error == "scope_unloaded"

    def test_passive_tool_not_gated_without_program(self):
        # subfinder is passive — it must NOT be refused on scope grounds even
        # with no program. It may fail for an unrelated reason (missing binary).
        r = R.dispatch("subfinder", {"domain": "acme.com"}, _ctx(program=None))
        assert r.error != "scope_unloaded"
        assert "scope refused" not in (r.summary or "")


# ── per-target gate for discovered hosts ───────────────────────────
class TestPerTargetGate:

    def test_out_of_scope_target_refused(self):
        r = R.dispatch("graphw00f", {"target": "evil.example.org"}, _ctx(INTIGRITI))
        assert r.ok is False
        assert r.error == "out_of_scope"

    def test_out_of_scope_wins_over_wildcard(self):
        # careers.acme.com matches *.acme.com but is explicitly out of scope.
        r = R.dispatch("katana", {"target": "careers.acme.com"}, _ctx(INTIGRITI))
        assert r.ok is False
        assert r.error == "out_of_scope"

    def test_in_scope_wildcard_host_passes_gate(self):
        # api.acme.com is in scope — the gate must allow it through to the
        # handler (which then fails only because the binary is absent).
        r = R.dispatch("graphw00f", {"target": "api.acme.com"}, _ctx(INTIGRITI))
        assert r.error != "out_of_scope"
        assert r.error != "scope_unloaded"

    def test_apex_not_covered_by_wildcard_alone(self):
        prog = {"name": "x", "platform": "intigriti", "platform_handle": "g",
                "in_scope": [{"type": "wildcard", "value": "*.acme.com"}]}
        # acme.com apex is NOT matched by *.acme.com per doctrine.
        r = R.dispatch("katana", {"target": "acme.com"}, _ctx(prog))
        assert r.ok is False
        assert r.error == "out_of_scope"


# ── host-list filtering (DB-driven active tools) ───────────────────
class TestHostListFilter:

    def test_drops_out_of_scope_discovered_hosts(self):
        hosts = ["api.acme.com", "careers.acme.com", "evil.org", "acme.com"]
        kept = R._hosts_in_scope(hosts, INTIGRITI)
        assert "api.acme.com" in kept
        assert "acme.com" in kept
        assert "careers.acme.com" not in kept   # explicit out-of-scope
        assert "evil.org" not in kept           # unrelated host

    def test_no_program_keeps_nothing(self):
        assert R._hosts_in_scope(["api.acme.com"], None) == []


# ── identity headers (#2) ──────────────────────────────────────────
class TestHeaderArgs:

    def test_intigriti_header_rendered(self):
        assert R._header_args(INTIGRITI) == ["-H", "X-Intigriti-Username: grover"]

    def test_hackerone_user_agent_rendered(self):
        prog = {"platform": "hackerone", "platform_handle": "grover"}
        assert R._header_args(prog) == [
            "-H", "User-Agent: grover-bb-research (hackerone.com/grover)"]

    def test_no_handle_no_headers(self):
        assert R._header_args({"platform": "intigriti"}) == []

    def test_no_program_no_headers(self):
        assert R._header_args(None) == []

    def test_templates_stay_clean(self):
        # Headers are appended at run time (matching main._opsec_flags), not
        # baked into templates — this keeps REGISTRY in lockstep with
        # main._DEFAULT_TOOLS (see test_tools_cloud drift guard).
        for name in ("httpx", "nuclei", "katana"):
            assert "$HEADER_ARGS$" not in R.REGISTRY[name].cmd_template


# ── end-to-end: scope filter + header injection reach the command ──
class TestNucleiIntegration:

    def _seed(self, db):
        for host, live in [("api.acme.com", 1), ("careers.acme.com", 1),
                           ("evil.org", 1)]:
            db.execute("INSERT OR IGNORE INTO subdomains(domain, subdomain) "
                       "VALUES(?,?)", ("acme.com", host))
            db.execute("UPDATE subdomains SET http_status=200 "
                       "WHERE domain=? AND subdomain=?", ("acme.com", host))
        db.commit()

    def test_nuclei_filters_scope_and_injects_header(self, migrated_db, tmp_path,
                                                     monkeypatch):
        self._seed(migrated_db)
        captured = {}

        def fake_run_proc(cmd, **kw):
            captured["cmd"] = cmd
            # emulate the input file written just before the call
            return 0, "", ""

        monkeypatch.setattr(R, "which", lambda b: "/usr/bin/" + b)
        monkeypatch.setattr(R, "run_proc", fake_run_proc)

        ctx = _ctx(program=INTIGRITI, tmp=str(tmp_path), db=migrated_db)
        R.dispatch("nuclei", {}, ctx)

        cmd = captured["cmd"]
        # header injected (appended after the template, like main._opsec_flags)
        assert "-H" in cmd
        assert "X-Intigriti-Username: grover" in cmd
        # scope filter applied to the discovered host list. Read the input file
        # from its known workdir path (not re-parsed from the shlex-split argv,
        # which would mangle a Windows backslash path in the test env).
        import os
        inp = os.path.join(str(tmp_path), "nuclei_input.txt")
        hosts = open(inp, encoding="utf-8").read().split()
        assert "api.acme.com" in hosts
        assert "careers.acme.com" not in hosts   # explicit out-of-scope dropped
        assert "evil.org" not in hosts           # unrelated host dropped
