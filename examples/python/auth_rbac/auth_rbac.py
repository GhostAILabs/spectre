"""Authentication, MFA, and RBAC admin-elevation state machine (Python mirror of examples/rust/auth_rbac/auth_rbac.rs).

Models login, failed-attempt lockout, MFA verification, allowlisted admin elevation,
and session revocation, and proves no privilege escalation or unauthorized admin effects.
"""

from __future__ import annotations

import pathlib
import sys

try:
    import spectre
except ImportError:
    _py_dir = (
        pathlib.Path(__file__).resolve().parents[3]
        / "bindings"
        / "python"
        / "python"
    )
    if _py_dir.exists():
        sys.path.insert(0, str(_py_dir))
    import spectre

TERMINAL_PHASES = frozenset({"Locked", "Revoked"})


def make_auth_state(max_failed_attempts: int, admin_allowlist: list[str]) -> dict:
    return {
        "status": "Anonymous",
        "user": None,
        "mfa_verified": False,
        "role": "Guest",
        "failed_attempts": 0,
        "max_failed_attempts": max_failed_attempts,
        "admin_allowlist": list(admin_allowlist),
    }


def phase(state: dict) -> str:
    return state["status"]


def is_terminal(state: dict) -> bool:
    return state["status"] in TERMINAL_PHASES


def _apply_common(state: dict, event: dict) -> tuple[dict, list[dict]] | None:
    kind = event["type"]
    if kind == "FailedAuth":
        nxt = dict(state)
        nxt["failed_attempts"] += 1
        if nxt["failed_attempts"] >= state["max_failed_attempts"]:
            nxt["status"] = "Locked"
            nxt["user"] = None
            nxt["mfa_verified"] = False
            nxt["role"] = "Guest"
            msg = "locked after max failed attempts"
        else:
            msg = f"failed auth {nxt['failed_attempts']}/{state['max_failed_attempts']}"
        return nxt, [{"type": "AuditLog", "message": msg}]
    if kind == "Revoke":
        nxt = dict(state)
        nxt["status"] = "Revoked"
        nxt["user"] = None
        nxt["mfa_verified"] = False
        nxt["role"] = "Guest"
        return nxt, [{"type": "AuditLog", "message": "session revoked"}]
    return None


def on_anonymous(state: dict, event: dict) -> tuple[dict, list[dict]]:
    common = _apply_common(state, event)
    if common is not None:
        return common

    nxt = dict(state)
    if event["type"] == "Login" and event["user"]:
        nxt["status"] = "Authenticated"
        nxt["user"] = event["user"]
        nxt["mfa_verified"] = False
        nxt["role"] = "Member"
        nxt["failed_attempts"] = 0
        msg = f"login: {event['user']}"
    elif event["type"] == "Login":
        msg = "login denied: empty user"
    else:
        msg = "denied: unauthenticated"
    return nxt, [{"type": "AuditLog", "message": msg}]


def on_authenticated(state: dict, event: dict) -> tuple[dict, list[dict]]:
    common = _apply_common(state, event)
    if common is not None:
        return common

    nxt = dict(state)
    kind = event["type"]
    if kind == "Logout":
        nxt["status"] = "Anonymous"
        nxt["user"] = None
        nxt["mfa_verified"] = False
        nxt["role"] = "Guest"
        nxt["failed_attempts"] = 0
        msg = "logged out"
    elif kind == "VerifyMfa":
        nxt["mfa_verified"] = True
        msg = "mfa verified"
    elif (
        kind == "RequestAdmin"
        and state["mfa_verified"]
        and state["user"] in state["admin_allowlist"]
    ):
        nxt["status"] = "AdminSession"
        nxt["role"] = "Admin"
        msg = f"admin granted: {state['user']}"
    elif kind == "RequestAdmin":
        msg = "admin escalation denied"
    elif kind == "RunAdminAction":
        msg = "denied: not admin"
    else:
        msg = "ignored: already authenticated"
    return nxt, [{"type": "AuditLog", "message": msg}]


def on_admin_session(state: dict, event: dict) -> tuple[dict, list[dict]]:
    common = _apply_common(state, event)
    if common is not None:
        return common

    nxt = dict(state)
    fx: list[dict] = []
    kind = event["type"]
    if kind == "Logout":
        nxt["status"] = "Anonymous"
        nxt["user"] = None
        nxt["mfa_verified"] = False
        nxt["role"] = "Guest"
        nxt["failed_attempts"] = 0
        msg = "logged out"
    elif kind == "RunAdminAction":
        fx.append(
            {
                "type": "ExecuteAdminAction",
                "user": state["user"],
                "action": event["action"],
            }
        )
        msg = f"admin action by {state['user']}: {event['action']}"
    else:
        msg = "ignored: already admin"
    fx.append({"type": "AuditLog", "message": msg})
    return nxt, fx


TRANSITIONS = {
    "Anonymous": on_anonymous,
    "Authenticated": on_authenticated,
    "AdminSession": on_admin_session,
}


INVARIANTS = {
    "admin_session_requires_admin_role_and_mfa": lambda s: (
        s["status"] != "AdminSession"
        or (s["role"] == "Admin" and s["mfa_verified"] and s["user"] is not None)
    )
    or "AdminSession needs Admin + MFA",
    "locked_after_max_failures": lambda s: (
        s["failed_attempts"] < s["max_failed_attempts"] or is_terminal(s)
    )
    or "max failures without terminal",
    "anonymous_has_no_privilege": lambda s: (
        s["status"] != "Anonymous"
        or (s["role"] == "Guest" and not s["mfa_verified"] and s["user"] is None)
    )
    or "Anonymous holds privilege",
}

POST_CONDITIONS = {
    "no_unauthorized_admin_effect": lambda old, _ev, _nxt, fx: (
        not any(e["type"] == "ExecuteAdminAction" for e in fx)
        or (
            old["status"] == "AdminSession"
            and old["role"] == "Admin"
            and old["mfa_verified"]
        )
    )
    or "admin effect outside AdminSession",
    "no_privilege_escalation": lambda old, _ev, nxt, _fx: (
        nxt["max_failed_attempts"] == old["max_failed_attempts"]
        and nxt["admin_allowlist"] == old["admin_allowlist"]
        and (
            nxt["role"] != "Admin"
            or (
                nxt["user"] in nxt["admin_allowlist"]
                and nxt["status"] in ("Authenticated", "AdminSession")
            )
        )
    )
    or "unauthorized Admin or mutated auth policy",
    "terminal_sessions_stay_dead": lambda old, _ev, nxt, fx: (
        not is_terminal(old) or (nxt == old and len(fx) == 0)
    )
    or "terminal session mutated",
}


def events_for(users: list[str], actions: list[str]) -> list[dict]:
    evs: list[dict] = [{"type": "Login", "user": u} for u in users]
    evs.extend(
        [
            {"type": "FailedAuth"},
            {"type": "VerifyMfa"},
            {"type": "RequestAdmin"},
        ]
    )
    evs.extend({"type": "RunAdminAction", "action": a} for a in actions)
    evs.extend([{"type": "Logout"}, {"type": "Revoke"}])
    return evs


BFS_EVENTS = events_for(["alice", "bob", ""], ["rotate-keys"])
FUZZ_EVENTS = events_for(["alice", "bob", "carol", "dave", ""], ["rotate-keys", "delete-tenant"])


def main() -> None:
    print("=== Auth / MFA / RBAC (Python) ===")

    # 1. Exhaustive BFS verification (fuzz=False)
    bfs = spectre.verify(
        make_auth_state(3, ["alice"]),
        transitions=TRANSITIONS,
        events=lambda _s: BFS_EVENTS,
        phase=phase,
        is_terminal=is_terminal,
        invariants=INVARIANTS,
        post=POST_CONDITIONS,
        max_states=10_000,
        fuzz=False,
    )
    assert bfs.ok and bfs.exhaustive and bfs.phases_reached == 5, bfs
    print(
        f"PASS [Exhaustive BFS]: {bfs.states_explored} states, "
        f"{bfs.transitions_explored} transitions, {bfs.phases_reached} phases, "
        f"exhaustive={bfs.exhaustive}"
    )

    # 2. Hybrid BFS + coverage-guided fuzzing
    hybrid = spectre.verify(
        make_auth_state(5, ["alice", "carol"]),
        transitions=TRANSITIONS,
        events=lambda _s: FUZZ_EVENTS,
        phase=phase,
        is_terminal=is_terminal,
        invariants=INVARIANTS,
        post=POST_CONDITIONS,
        max_states=20,
        fuzz={"iterations": 500, "max_steps": 24, "rng_seed": 0x5EED_0002},
    )
    assert hybrid.ok and not hybrid.exhaustive and hybrid.phases_reached == 5, hybrid
    print(
        f"PASS [Hybrid BFS+Fuzz]: {hybrid.states_explored} states, "
        f"{hybrid.transitions_explored} transitions, {hybrid.phases_reached} phases, "
        f"exhaustive={hybrid.exhaustive}"
    )

    # 3. Negative proof: deliberately broken post-condition is caught and shrunk to 4 steps
    broken_post = {
        **POST_CONDITIONS,
        "forbid_all_admin_actions_bug": lambda _old, _ev, _nxt, fx: (
            not any(e["type"] == "ExecuteAdminAction" for e in fx)
        )
        or "admin action unexpectedly executed",
    }
    neg = spectre.verify(
        make_auth_state(5, ["alice", "carol"]),
        transitions=TRANSITIONS,
        events=lambda _s: FUZZ_EVENTS,
        phase=phase,
        is_terminal=is_terminal,
        invariants=INVARIANTS,
        post=broken_post,
        max_states=5,
        fuzz={"iterations": 2_000, "max_steps": 24, "rng_seed": 42},
    )
    assert not neg.ok and neg.violation is not None, "broken post-condition must be caught"
    v = neg.violation
    assert v.kind == "post_condition" and v.rule == "forbid_all_admin_actions_bug", v
    assert len(v.trace) == 4, f"expected minimal 4-step trace, got {v.trace}"
    print(
        f"PASS [Negative Proof]: caught {v.kind} `{v.rule}` and shrunk trace to "
        f"{len(v.trace)} steps: {v.trace}"
    )


if __name__ == "__main__":
    main()
