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
        # handler (which then fails cleanly because the binary is absent, not
        # with a TypeError).
        r = R.dispatch("graphw00f", {"target": "api.acme.com"}, _ctx(INTIGRITI))
        assert r.error == "missing"

    def test_apex_not_covered_by_wildcard_alone(self):
        prog = {"name": "x", "platform": "intigriti", "platform_handle": "g",
                "in_scope": [{"type": "wildcard", "value": "*.acme.com"}]}
        # acme.com apex is NOT matched by *.acme.com per doctrine.
        r = R.dispatch("katana", {"target": "acme.com"}, _ctx(prog))
        assert r.ok is False
        assert r.error == "out_of_scope"

    def test_param_precedence_bypass_blocked_adaptive(self):
        # In-scope url alongside out-of-scope domain must be refused.
        r = R.dispatch("katana", {"url": "api.acme.com", "domain": "careers.acme.com"},
                       _ctx(INTIGRITI))
        assert r.ok is False
        assert r.error == "out_of_scope"

    def test_param_precedence_bypass_blocked_active_enum(self):
        # Active enum tools (bbot/shuffledns) read args["domain"]; supplying
        # an in-scope target decoy must not bypass scope_refusal.
        r = R.dispatch("bbot", {"target": "api.acme.com", "domain": "careers.acme.com"},
                       _ctx(INTIGRITI))
        assert r.ok is False
        assert r.error == "out_of_scope"

    def test_empty_target_refused_fail_closed(self):
        r = R.scope_refusal(R.REGISTRY["katana"], {}, _ctx(INTIGRITI, domain=""))
        assert r is not None
        assert r.ok is False
        assert r.error == "missing_target"

    def test_secretfinder_is_active_and_gated(self):
        assert R.safety_class_of("secretfinder") == "low_active"
        r1 = R.dispatch("secretfinder", {"target": "https://careers.acme.com/app.js"},
                        _ctx(program=None))
        assert r1.ok is False
        assert r1.error == "scope_unloaded"
        r2 = R.dispatch("secretfinder", {"target": "https://careers.acme.com/app.js"},
                        _ctx(INTIGRITI))
        assert r2.ok is False
        assert r2.error == "out_of_scope"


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


class TestWildcardOnlyAndRedirectHardening:

    def test_wildcard_only_program_allows_db_tools_on_in_scope_subs(
        self, migrated_db, tmp_path, monkeypatch
    ):
        prog = {
            "name": "acme-wild",
            "platform": "intigriti",
            "platform_handle": "grover",
            "in_scope": [{"type": "wildcard", "value": "*.acme.com"}],
            "out_of_scope": [{"type": "domain", "value": "careers.acme.com"}],
        }
        for host in ("acme.com", "api.acme.com", "careers.acme.com"):
            migrated_db.execute(
                "INSERT INTO subdomains(domain, subdomain, http_status) VALUES(?,?,200)",
                ("acme.com", host),
            )
        migrated_db.commit()

        ran = []
        monkeypatch.setattr(R, "which", lambda b: "/usr/bin/" + b)
        monkeypatch.setattr(R, "run_proc", lambda cmd, **kw: (ran.append(cmd) or (0, "", "")))

        ctx = _ctx(program=prog, domain="acme.com", tmp=str(tmp_path), db=migrated_db)
        for tool, fname in (("httpx", "httpx_input.txt"),
                            ("nuclei", "nuclei_input.txt"),
                            ("gowitness", "gowitness_urls.txt")):
            res = R.dispatch(tool, {}, ctx)
            assert res.ok is True, f"{tool} failed on wildcard-only program: {res}"
            content = (tmp_path / fname).read_text(encoding="utf-8")
            assert "api.acme.com" in content
            assert "careers.acme.com" not in content
            # Apex must not be probed when only *.acme.com is in scope.
            lines = [l.replace("https://", "").strip() for l in content.splitlines() if l.strip()]
            assert "acme.com" not in lines

    def test_dnsx_drops_out_of_scope_subdomains(self, migrated_db, tmp_path, monkeypatch):
        for host in ("api.acme.com", "careers.acme.com"):
            migrated_db.execute(
                "INSERT INTO subdomains(domain, subdomain) VALUES(?,?)",
                ("acme.com", host),
            )
        migrated_db.commit()
        monkeypatch.setattr(R, "which", lambda b: "/usr/bin/" + b)
        monkeypatch.setattr(R, "run_proc", lambda cmd, **kw: (0, "", ""))

        ctx = _ctx(program=INTIGRITI, tmp=str(tmp_path), db=migrated_db)
        R.dispatch("dnsx", {}, ctx)
        hosts = (tmp_path / "dnsx_input.txt").read_text(encoding="utf-8").split()
        assert hosts == ["api.acme.com"]

    def test_httpx_drops_out_of_scope_redirect_output_before_db_write(
        self, migrated_db, tmp_path, monkeypatch
    ):
        import json
        migrated_db.execute(
            "INSERT INTO subdomains(domain, subdomain) VALUES('acme.com', 'api.acme.com')"
        )
        migrated_db.commit()

        def fake_run(cmd, **kw):
            out = tmp_path / "httpx_output.jsonl"
            out.write_text(
                json.dumps({"url": "https://api.acme.com", "status_code": 200, "title": "API"}) + "\n"
                + json.dumps({"url": "https://careers.acme.com/login", "status_code": 200, "title": "OOS"}) + "\n"
                + json.dumps({"url": "https://evil.example.org/admin", "status_code": 200, "title": "Evil"}) + "\n",
                encoding="utf-8",
            )
            return 0, "", ""

        monkeypatch.setattr(R, "which", lambda b: "/usr/bin/" + b)
        monkeypatch.setattr(R, "run_proc", fake_run)

        ctx = _ctx(program=INTIGRITI, tmp=str(tmp_path), db=migrated_db)
        res = R.dispatch("httpx", {}, ctx)
        assert res.ok is True
        rows = [r[0] for r in migrated_db.execute(
            "SELECT subdomain FROM subdomains WHERE http_status IS NOT NULL"
        ).fetchall()]
        assert rows == ["api.acme.com"]

    def test_adaptive_flags_headers_output_substitution_and_url_filtering(
        self, tmp_path, monkeypatch
    ):
        captured = []
        def fake_run(cmd, **kw):
            captured.append(cmd)
            return 0, "https://api.acme.com/ok\nhttps://careers.acme.com/oos\nhttps://evil.org/x\n", ""

        monkeypatch.setattr(R, "which", lambda b: "/usr/bin/" + b)
        monkeypatch.setattr(R, "run_proc", fake_run)

        h1_prog = {
            "name": "acme",
            "platform": "hackerone",
            "platform_handle": "grover",
            "headers": {"X-Custom-BB": "token123"},
            "in_scope": [{"type": "wildcard", "value": "*.acme.com"}],
            "out_of_scope": [{"type": "domain", "value": "careers.acme.com"}],
        }
        ctx = _ctx(program=h1_prog, tmp=str(tmp_path))

        # katana: $OUTPUT$ substituted + off-scope URLs stripped from items
        r_kat = R.dispatch("katana", {"target": "https://api.acme.com"}, ctx)
        assert r_kat.ok is True
        assert "$OUTPUT$" not in captured[-1]
        assert "https://api.acme.com/ok" in r_kat.items[0]
        assert "careers.acme.com" not in r_kat.items[0]
        assert "evil.org" not in r_kat.items[0]

        # ffuf: verified -H headers appended (both custom + platform)
        R.dispatch("ffuf", {"target": "api.acme.com"}, ctx)
        assert "X-Custom-BB: token123" in captured[-1]
        assert any("grover-bb-research" in tok for tok in captured[-1])

        # sqlmap: --ignore-redirects added, --random-agent stripped, -A <UA> set
        R.dispatch("sqlmap", {"target": "https://api.acme.com/item?id=1"}, ctx)
        assert "--ignore-redirects" in captured[-1]
        assert "--random-agent" not in captured[-1]
        assert "-A" in captured[-1]

        # wafw00f: -r (--noredirect) + -H <headers-file> written to disk
        R.dispatch("wafw00f", {"target": "https://api.acme.com"}, ctx)
        assert "-r" in captured[-1]
        assert "-H" in captured[-1]
        hfile = tmp_path / "wafw00f_headers.txt"
        assert hfile.is_file()
        assert "X-Custom-BB: token123" in hfile.read_text(encoding="utf-8")


class TestScopeGuardNormalizationAndLocalLab:

    def test_local_lab_scope_file_matches_itself(self):
        import scope_guard
        from pathlib import Path
        lab = scope_guard.load_program(
            Path(__file__).parent / "e2e" / "scope_local_lab.json"
        )
        for target in ("localhost:3000", "http://localhost:3000",
                       "127.0.0.1:3000", "http://127.0.0.1:3000/rest/products"):
            assert scope_guard.check(target, lab)["allowed"] is True, target

    def test_out_of_scope_url_and_port_rules_block_wildcard(self):
        import scope_guard
        prog = {
            "in_scope": [{"type": "wildcard", "value": "*.acme.com"}],
            "out_of_scope": [
                {"type": "url", "value": "https://careers.acme.com"},
                {"type": "domain", "value": "billing.acme.com:8443"},
            ],
        }
        assert scope_guard.check("careers.acme.com", prog)["allowed"] is False
        assert scope_guard.check("https://careers.acme.com/jobs", prog)["allowed"] is False
        assert scope_guard.check("billing.acme.com", prog)["allowed"] is False
        assert scope_guard.check("https://billing.acme.com:8443/pay", prog)["allowed"] is False
        assert scope_guard.check("api.acme.com", prog)["allowed"] is True

    def test_attack_ssrf_blocks_cross_origin_redirect_and_sends_headers_on_local_lab(self):
        """Live loopback test (127.0.0.1 only): proves 0 requests reach the
        out-of-scope redirect target and program headers reach the in-scope server."""
        import http.server
        import threading
        from attack import ssrf

        in_log, oos_log = [], []

        def _mk(log, redirect_to=None):
            class _H(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    log.append({"path": self.path, "headers": dict(self.headers)})
                    if redirect_to:
                        self.send_response(302)
                        self.send_header("Location", redirect_to)
                        self.end_headers()
                    else:
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b"ok")

                def log_message(self, *a):
                    pass
            return _H

        oos_srv = http.server.HTTPServer(("127.0.0.1", 0), _mk(oos_log))
        oos_port = oos_srv.server_address[1]
        in_srv = http.server.HTTPServer(
            ("127.0.0.1", 0),
            _mk(in_log, redirect_to=f"http://127.0.0.2:{oos_port}/leaked"),
        )
        in_port = in_srv.server_address[1]

        t1 = threading.Thread(target=oos_srv.serve_forever, daemon=True)
        t2 = threading.Thread(target=in_srv.serve_forever, daemon=True)
        t1.start()
        t2.start()
        try:
            lab_prog = {
                "name": "local-lab",
                "platform": "intigriti",
                "platform_handle": "grover",
                "in_scope": [{"type": "domain", "value": "127.0.0.1"}],
                "out_of_scope": [{"type": "domain", "value": "127.0.0.2"}],
            }
            ssrf.run(
                f"http://127.0.0.1:{in_port}/redir",
                {"interactsh_url": "oast.invalid", "candidate_params": ["url"], "program": lab_prog},
            )
            assert len(in_log) == 1
            assert in_log[0]["headers"].get("X-Intigriti-Username") == "grover"
            assert len(oos_log) == 0

            # Also verify initial out-of-scope target is refused with 0 hits.
            r_oos = ssrf.run(
                f"http://127.0.0.2:{oos_port}/direct",
                {"interactsh_url": "oast.invalid", "candidate_params": ["url"], "program": lab_prog},
            )
            assert r_oos.success is False
            assert "scope refused" in (r_oos.error or "")
            assert len(oos_log) == 0
        finally:
            in_srv.shutdown()
            oos_srv.shutdown()
