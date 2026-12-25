"""Unit and protocol-parity tests for `spectre.worker` (`spectre-worker/v1`)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import unittest

import spectre
from spectre.worker import _create_line_handler, serve


def _make_counter() -> spectre.Machine:
    def transition(s: dict, e: dict):
        if s["phase"] == "counting" and e.get("type") == "Inc" and s["count"] < 2:
            nxt = s["count"] + 1
            return (
                {
                    "phase": "done" if nxt >= 2 else "counting",
                    "count": nxt,
                    "_seq": s["_seq"] + 1,
                },
                [{"type": "Counted", "value": nxt}],
            )
        return None

    return spectre.Machine(
        {"phase": "counting", "count": 0, "_seq": 0},
        events=[],
        transition=transition,
        phase=lambda s: s["phase"],
        terminal=lambda s: s["phase"] == "done",
    )


class TestWorkerProtocol(unittest.TestCase):
    def test_hello_init_step_crash_roundtrip(self) -> None:
        handle = _create_line_handler(
            {
                "counter": {
                    "machine": _make_counter(),
                    "on_crash": lambda s: {**s, "_seq": 0},
                }
            }
        )

        self.assertEqual(
            json.loads(handle({"op": "hello", "v": 1})),
            {"ok": True, "result": {"v": 1, "machines": ["counter"]}},
        )
        self.assertFalse(json.loads(handle({"op": "hello", "v": 99}))["ok"])

        init_resp = json.loads(handle({"op": "init", "machine": "counter"}))
        self.assertEqual(
            init_resp,
            {
                "ok": True,
                "result": {
                    "state": {"_seq": 0, "count": 0, "phase": "counting"},
                    "phase": "counting",
                    "terminal": False,
                },
            },
        )

        step_ok = json.loads(
            handle(
                {
                    "op": "step",
                    "machine": "counter",
                    "state": init_resp["result"]["state"],
                    "event": {"type": "Inc"},
                }
            )
        )
        self.assertEqual(
            step_ok,
            {
                "ok": True,
                "result": {
                    "state": {"_seq": 1, "count": 1, "phase": "counting"},
                    "phase": "counting",
                    "terminal": False,
                    "effects": [{"type": "Counted", "value": 1}],
                },
            },
        )

        step_rej = json.loads(
            handle(
                {
                    "op": "step",
                    "machine": "counter",
                    "state": init_resp["result"]["state"],
                    "event": {"type": "Noop"},
                }
            )
        )
        self.assertEqual(step_rej, {"ok": True, "result": None})

        crashed = json.loads(
            handle(
                {
                    "op": "crash",
                    "machine": "counter",
                    "state": step_ok["result"]["state"],
                }
            )
        )
        self.assertEqual(
            crashed,
            {
                "ok": True,
                "result": {
                    "state": {"_seq": 0, "count": 1, "phase": "counting"},
                    "phase": "counting",
                    "terminal": False,
                },
            },
        )

    def test_strict_json_wire_rejections_and_null_init(self) -> None:
        bad_states = [
            ("neg_zero", {"n": -0.0}, r"-0\.0"),
            ("nan", {"n": float("nan")}, r"non-finite"),
            ("inf", {"n": float("inf")}, r"non-finite"),
            ("unsafe_int", {"n": 2**53}, r"safe-integer"),
            ("unsafe_int_float", {"n": float(2**53)}, r"safe-integer"),
            ("tuple", (1, 2), r"tuple"),
            ("set", {1, 2}, r"set"),
            ("non_str_key", {1: "a"}, r"str dict keys"),
        ]
        for label, bad_state, pattern in bad_states:
            m = spectre.Machine(bad_state, events=[], transition=lambda s, e: None, phase=lambda s: "p")
            resp = json.loads(_create_line_handler({"m": m})({"op": "init", "machine": "m"}))
            self.assertFalse(resp["ok"], f"{label} should fail")
            self.assertRegex(resp["error"], pattern)

        # Legitimate None (JSON null) initial state works
        null_m = spectre.Machine(
            None,
            events=[],
            transition=lambda s, e: ({"v": 1}, []) if e == "set" else None,
            phase=lambda s: "empty" if s is None else "set",
        )
        resp = json.loads(_create_line_handler({"n": null_m})({"op": "init", "machine": "n"}))
        self.assertEqual(
            resp,
            {"ok": True, "result": {"state": None, "phase": "empty", "terminal": False}},
        )

    def test_phase_and_terminal_computed_on_normalized_wire_state(self) -> None:
        m = spectre.Machine(
            {"b": 2, "a": 1},
            events=[],
            transition=lambda s, e: ({"b": 2, "a": 1}, []) if e == "swap" else None,
            phase=lambda s: ",".join(s.keys()),
            terminal=lambda s: next(iter(s.keys())) == "a",
        )
        handle = _create_line_handler({"m": m})
        init_resp = json.loads(handle({"op": "init", "machine": "m"}))
        self.assertEqual(init_resp["result"]["phase"], "a,b")
        self.assertTrue(init_resp["result"]["terminal"])

    def test_subprocess_stdio_is_utf8_independent_of_pythonioencoding(self) -> None:
        script = """
import spectre
from spectre.worker import serve
machine = spectre.Machine(
    {"n": 0}, events=[],
    transition=lambda state, event: ({"n": state["n"] + 1}, [event]),
    phase=lambda state: "ready",
)
serve({"m": machine})
"""
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join(
            filter(None, [os.path.abspath("bindings/python/python"), env.get("PYTHONPATH", "")])
        )
        env["PYTHONIOENCODING"] = "cp1252"
        request = json.dumps(
            {"op": "step", "machine": "m", "state": {"n": 0}, "event": "é"},
            ensure_ascii=False,
        ).encode("utf-8") + b"\n"
        proc = subprocess.run(
            [sys.executable, "-c", script], input=request, capture_output=True, env=env, check=True
        )
        response = json.loads(proc.stdout.decode("utf-8"))
        self.assertIn("result", response, response)
        self.assertEqual(response["result"]["effects"], ["é"])

    def test_serve_ndjson_and_redirects_stdout_to_stderr(self) -> None:
        def transition(s: dict, e: str):
            print("stray py print:", e)
            if e == "inc":
                return {"n": s["n"] + 1}, ["bumped"]
            return None

        m = spectre.Machine({"n": 0}, events=[], transition=transition, phase=lambda s: "ready")
        inp = io.StringIO(
            "\n".join(
                [
                    json.dumps({"op": "hello", "v": 1}),
                    json.dumps({"op": "init", "machine": "m"}),
                    json.dumps({"op": "step", "machine": "m", "state": {"n": 0}, "event": "inc"}),
                ]
            )
            + "\n"
        )
        out = io.StringIO()
        err = io.StringIO()

        serve({"m": m}, input=inp, output=out, stderr=err)

        lines = [json.loads(line) for line in out.getvalue().strip().splitlines()]
        self.assertEqual(
            lines,
            [
                {"ok": True, "result": {"v": 1, "machines": ["m"]}},
                {"ok": True, "result": {"state": {"n": 0}, "phase": "ready", "terminal": False}},
                {
                    "ok": True,
                    "result": {
                        "state": {"n": 1},
                        "phase": "ready",
                        "terminal": False,
                        "effects": ["bumped"],
                    },
                },
            ],
        )
        self.assertIn("stray py print: inc", err.getvalue())


if __name__ == "__main__":
    unittest.main()
