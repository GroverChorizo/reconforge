"""Shared base for attack/* exploitation primitives.

Each primitive module (replay, ssrf, jwt, graphql, race, massassign) exports
a single ``run(target, opts) -> AttackResult`` function so the Hunter agent
can call them uniformly. Modules are minimum-viable today (Phase B); the
real-world hardening — Interactsh polling, hashcat secret cracking, full
Turbo-Intruder semantics — lands in Phase E when agents drive the chain.

Scope is enforced by ``core/scope_guard.py`` upstream of any module here;
nothing in this folder revalidates scope itself. Callers must ensure
``target`` is in-scope.
"""
from __future__ import annotations

import contextlib
import contextvars
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Iterator, List, Optional


@dataclass
class AttackResult:
    """Uniform return type for every primitive in ``attack/``.

    Field semantics:
      technique  — short identifier ("idor", "ssrf", "jwt", "graphql",
                   "race", "massassign"); matches the module filename.
      success    — True iff the primitive observed evidence of the
                   vulnerability. False on negative findings AND on
                   inconclusive/errored runs (use ``error`` to discriminate).
      confidence — 0.0–1.0. 0.9+ → high-confidence finding; 0.6–0.9
                   → analyst review; <0.6 → telemetry only.
      evidence   — list of dicts. Each entry is a structured request/
                   response pair, observed signal, or correlated OOB hit.
                   Hunter writes these into the ``findings`` table.
      summary    — single-sentence operator-facing description.
      error      — populated iff the primitive could not complete (missing
                   token, network error, dependency missing). On error,
                   success is False and confidence is 0.
    """
    technique: str
    success:    bool
    confidence: float = 0.0
    evidence:   List[Dict[str, Any]] = field(default_factory=list)
    summary:    str = ""
    error:      Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AttackError(RuntimeError):
    """Raised internally by primitives when an input is malformed beyond
    the module's ability to return a meaningful AttackResult. Callers
    should catch and translate; never surface to UI."""


class ScopeRefusalError(AttackError):
    """Raised when an initial URL or redirect target falls outside scope."""


_ACTIVE_PROGRAM: contextvars.ContextVar[Optional[Dict[str, Any]]] = (
    contextvars.ContextVar("reconforge_attack_program", default=None)
)


@contextlib.contextmanager
def scoped_program(program: Optional[Dict[str, Any]]) -> Iterator[None]:
    """Bind ``program`` scope for the duration of an attack primitive run."""
    tok = _ACTIVE_PROGRAM.set(program)
    try:
        yield
    finally:
        _ACTIVE_PROGRAM.reset(tok)


def check_target_scope(url: str, program: Optional[Dict[str, Any]]) -> Optional[str]:
    """Return a refusal reason if ``program`` is set and ``url`` is out of scope."""
    if not program:
        return None
    import scope_guard
    verdict = scope_guard.check(url, program)
    if not verdict.get("allowed"):
        return f"scope refused: {url} ({verdict.get('reason')})"
    return None


def merge_program_headers(headers: Optional[Dict[str, str]],
                          program: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """Return a copy of ``headers`` enriched with program identity headers.

    Caller-supplied auth headers are preserved; platform headers fill in any
    missing keys (case-insensitive) and attach required platform identifiers.
    """
    out = dict(headers or {})
    if not program:
        return out
    import scope_guard
    existing_lower = {k.lower() for k in out}
    for k, v in scope_guard.program_headers_for(program).items():
        if k.lower() not in existing_lower:
            out[k] = v
    return out


class _ScopeSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that refuses cross-host / out-of-scope redirects."""

    def __init__(self, program: Optional[Dict[str, Any]], orig_url: str) -> None:
        super().__init__()
        self._program = program
        self._orig_url = orig_url

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        import scope_guard
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if self._program:
            verdict = scope_guard.check(resolved, self._program)
            if not verdict.get("allowed"):
                raise ScopeRefusalError(
                    f"redirect blocked (out of scope): {resolved} "
                    f"({verdict.get('reason')})"
                )
        else:
            orig_parsed = urllib.parse.urlparse(self._orig_url)
            new_parsed = urllib.parse.urlparse(resolved)
            orig_netloc = (orig_parsed.hostname or "").lower(), orig_parsed.port
            new_netloc = (new_parsed.hostname or "").lower(), new_parsed.port
            if new_netloc != orig_netloc:
                raise ScopeRefusalError(
                    f"redirect blocked (cross-origin without scope): {resolved}"
                )
        next_req = super().redirect_request(req, fp, code, msg, headers, resolved)
        if next_req is not None and self._program:
            for k, v in scope_guard.program_headers_for(self._program).items():
                if not next_req.has_header(k):
                    next_req.add_header(k, v)
        return next_req


def safe_urlopen(req: urllib.request.Request, *, timeout: int = 15,
                 program: Optional[Dict[str, Any]] = None):
    """Open ``req`` with scope enforcement, program headers, and redirect safety.

    * If ``program`` (or the active ``scoped_program`` ContextVar) is set, the
      initial URL and every redirect hop are validated via ``scope_guard.check``
      and program headers are attached automatically.
    * Even without ``program``, cross-origin redirects are refused so an
      in-scope endpoint redirecting to an out-of-scope host never receives a hit.
    """
    prog = program if program is not None else _ACTIVE_PROGRAM.get()
    if prog:
        err = check_target_scope(req.full_url, prog)
        if err:
            raise ScopeRefusalError(err)
        import scope_guard
        for k, v in scope_guard.program_headers_for(prog).items():
            if not req.has_header(k):
                req.add_header(k, v)
    opener = urllib.request.build_opener(
        _ScopeSafeRedirectHandler(prog, req.full_url)
    )
    return opener.open(req, timeout=timeout)


def _result_error(technique: str, msg: str) -> AttackResult:
    """Helper: build an error result that the Hunter agent can treat as a
    skipped probe rather than a crash."""
    return AttackResult(
        technique=technique, success=False, confidence=0.0,
        evidence=[], summary=f"{technique}: skipped ({msg})", error=msg,
    )
