/**
 * Authentication, MFA, and RBAC admin-elevation state machine
 * (TypeScript mirror of examples/rust/auth_rbac/auth_rbac.rs).
 *
 * Models login, failed-attempt lockout, MFA verification, allowlisted admin elevation,
 * and session revocation, and proves no privilege escalation or unauthorized admin effects.
 */

import assert from "node:assert/strict";
import { verify, type InvariantFn, type PostConditionFn } from "../../../bindings/typescript";

type AuthPhase = "Anonymous" | "Authenticated" | "AdminSession" | "Locked" | "Revoked";
type Role = "Guest" | "Member" | "Admin";

interface AuthState {
  status: AuthPhase;
  user: string | null;
  mfaVerified: boolean;
  role: Role;
  failedAttempts: number;
  maxFailedAttempts: number;
  adminAllowlist: string[];
}

type AuthEvent =
  | { type: "Login"; user: string }
  | { type: "FailedAuth" }
  | { type: "VerifyMfa" }
  | { type: "RequestAdmin" }
  | { type: "RunAdminAction"; action: string }
  | { type: "Logout" }
  | { type: "Revoke" };

type AuthEffect =
  | { type: "AuditLog"; message: string }
  | { type: "ExecuteAdminAction"; user: string; action: string };

const makeAuthState = (
  maxFailedAttempts: number,
  adminAllowlist: string[]
): AuthState => ({
  status: "Anonymous",
  user: null,
  mfaVerified: false,
  role: "Guest",
  failedAttempts: 0,
  maxFailedAttempts,
  adminAllowlist: [...adminAllowlist],
});

const isTerminal = (s: AuthState): boolean =>
  s.status === "Locked" || s.status === "Revoked";

function transition(state: AuthState, event: AuthEvent): [AuthState, AuthEffect[]] {
  if (isTerminal(state)) {
    return [state, []];
  }

  const next: AuthState = { ...state };
  const fx: AuthEffect[] = [];
  let msg: string;

  if (event.type === "FailedAuth") {
    next.failedAttempts += 1;
    if (next.failedAttempts >= state.maxFailedAttempts) {
      next.status = "Locked";
      next.user = null;
      next.mfaVerified = false;
      next.role = "Guest";
      msg = "locked after max failed attempts";
    } else {
      msg = `failed auth ${next.failedAttempts}/${state.maxFailedAttempts}`;
    }
  } else if (event.type === "Revoke") {
    next.status = "Revoked";
    next.user = null;
    next.mfaVerified = false;
    next.role = "Guest";
    msg = "session revoked";
  } else if (
    (state.status === "Authenticated" || state.status === "AdminSession") &&
    event.type === "Logout"
  ) {
    next.status = "Anonymous";
    next.user = null;
    next.mfaVerified = false;
    next.role = "Guest";
    next.failedAttempts = 0;
    msg = "logged out";
  } else if (state.status === "Anonymous" && event.type === "Login" && event.user) {
    next.status = "Authenticated";
    next.user = event.user;
    next.mfaVerified = false;
    next.role = "Member";
    next.failedAttempts = 0;
    msg = `login: ${event.user}`;
  } else if (state.status === "Anonymous" && event.type === "Login") {
    msg = "login denied: empty user";
  } else if (state.status === "Anonymous") {
    msg = "denied: unauthenticated";
  } else if (state.status === "Authenticated" && event.type === "VerifyMfa") {
    next.mfaVerified = true;
    msg = "mfa verified";
  } else if (
    state.status === "Authenticated" &&
    state.mfaVerified &&
    event.type === "RequestAdmin" &&
    state.user !== null &&
    state.adminAllowlist.includes(state.user)
  ) {
    next.status = "AdminSession";
    next.role = "Admin";
    msg = `admin granted: ${state.user}`;
  } else if (state.status === "Authenticated" && event.type === "RequestAdmin") {
    msg = "admin escalation denied";
  } else if (state.status === "Authenticated" && event.type === "RunAdminAction") {
    msg = "denied: not admin";
  } else if (state.status === "Authenticated") {
    msg = "ignored: already authenticated";
  } else if (
    state.status === "AdminSession" &&
    event.type === "RunAdminAction" &&
    state.user !== null
  ) {
    fx.push({
      type: "ExecuteAdminAction",
      user: state.user,
      action: event.action,
    });
    msg = `admin action by ${state.user}: ${event.action}`;
  } else {
    msg = "ignored: already admin";
  }

  fx.push({ type: "AuditLog", message: msg });
  return [next, fx];
}

const INVARIANTS: Record<string, InvariantFn<AuthState>> = {
  admin_session_requires_admin_role_and_mfa: (s) =>
    s.status !== "AdminSession" ||
    (s.role === "Admin" && s.mfaVerified && s.user !== null) ||
    "AdminSession needs Admin + MFA",
  locked_after_max_failures: (s) =>
    s.failedAttempts < s.maxFailedAttempts ||
    isTerminal(s) ||
    "max failures without terminal",
  anonymous_has_no_privilege: (s) =>
    s.status !== "Anonymous" ||
    (s.role === "Guest" && !s.mfaVerified && s.user === null) ||
    "Anonymous holds privilege",
};

const POST_CONDITIONS: Record<
  string,
  PostConditionFn<AuthState, AuthEvent, AuthEffect>
> = {
  no_unauthorized_admin_effect: (old, _ev, _next, fx) =>
    !fx.some((e) => e.type === "ExecuteAdminAction") ||
    (old.status === "AdminSession" && old.role === "Admin" && old.mfaVerified) ||
    "admin effect outside AdminSession",
  no_privilege_escalation: (old, _ev, next) =>
    (next.maxFailedAttempts === old.maxFailedAttempts &&
      JSON.stringify(next.adminAllowlist) === JSON.stringify(old.adminAllowlist) &&
      (next.role !== "Admin" ||
        (next.user !== null &&
          next.adminAllowlist.includes(next.user) &&
          (next.status === "Authenticated" || next.status === "AdminSession")))) ||
    "unauthorized Admin or mutated auth policy",
  terminal_sessions_stay_dead: (old, _ev, next, fx) =>
    !isTerminal(old) ||
    (JSON.stringify(next) === JSON.stringify(old) && fx.length === 0) ||
    "terminal session mutated",
};

function eventsFor(users: string[], actions: string[]): AuthEvent[] {
  return [
    ...users.map((user): AuthEvent => ({ type: "Login", user })),
    { type: "FailedAuth" },
    { type: "VerifyMfa" },
    { type: "RequestAdmin" },
    ...actions.map((action): AuthEvent => ({ type: "RunAdminAction", action })),
    { type: "Logout" },
    { type: "Revoke" },
  ];
}

const BFS_EVENTS = eventsFor(["alice", "bob", ""], ["rotate-keys"]);
const FUZZ_EVENTS = eventsFor(
  ["alice", "bob", "carol", "dave", ""],
  ["rotate-keys", "delete-tenant"]
);

console.log("=== Auth / MFA / RBAC (TypeScript) ===");

// 1. Exhaustive BFS verification (fuzz: false)
const bfs = verify<AuthState, AuthEvent, AuthEffect>({
  init: makeAuthState(3, ["alice"]),
  transition,
  events: () => BFS_EVENTS,
  phase: (s) => s.status,
  isTerminal,
  invariants: INVARIANTS,
  post: POST_CONDITIONS,
  maxStates: 10_000,
  fuzz: false,
});
assert.equal(bfs.ok, true);
assert.equal(bfs.exhaustive, true);
assert.equal(bfs.phasesReached, 5);
console.log(
  `PASS [Exhaustive BFS]: ${bfs.statesExplored} states, ${bfs.transitionsExplored} transitions, ${bfs.phasesReached} phases, exhaustive=${bfs.exhaustive}`
);

// 2. Hybrid BFS + coverage-guided fuzzing
const hybrid = verify<AuthState, AuthEvent, AuthEffect>({
  init: makeAuthState(5, ["alice", "carol"]),
  transition,
  events: () => FUZZ_EVENTS,
  phase: (s) => s.status,
  isTerminal,
  invariants: INVARIANTS,
  post: POST_CONDITIONS,
  maxStates: 20,
  fuzz: { iterations: 500, maxSteps: 24, rngSeed: 0x5eed0002 },
});
assert.equal(hybrid.ok, true);
assert.equal(hybrid.exhaustive, false);
assert.equal(hybrid.phasesReached, 5);
console.log(
  `PASS [Hybrid BFS+Fuzz]: ${hybrid.statesExplored} states, ${hybrid.transitionsExplored} transitions, ${hybrid.phasesReached} phases, exhaustive=${hybrid.exhaustive}`
);

// 3. Negative proof: deliberately broken post-condition is caught and shrunk to 4 steps
const neg = verify<AuthState, AuthEvent, AuthEffect>({
  init: makeAuthState(5, ["alice", "carol"]),
  transition,
  events: () => FUZZ_EVENTS,
  phase: (s) => s.status,
  isTerminal,
  invariants: INVARIANTS,
  post: {
    ...POST_CONDITIONS,
    forbid_all_admin_actions_bug: (_old, _ev, _next, fx) =>
      !fx.some((e) => e.type === "ExecuteAdminAction") ||
      "admin action unexpectedly executed",
  },
  maxStates: 5,
  fuzz: { iterations: 2_000, maxSteps: 24, rngSeed: 42 },
});
assert.equal(neg.ok, false);
assert.ok(neg.violation);
assert.equal(neg.violation.kind, "PostCondition");
assert.equal(neg.violation.rule, "forbid_all_admin_actions_bug");
assert.equal(neg.violation.trace.length, 4);
console.log(
  `PASS [Negative Proof]: caught ${neg.violation.kind} \`${neg.violation.rule}\` and shrunk trace to ${neg.violation.trace.length} steps: ${JSON.stringify(neg.violation.trace)}`
);
