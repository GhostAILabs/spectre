#!/usr/bin/env python3
"""Verify cross-language API surface parity and banned-term lint against conformance/api_surface.json."""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SURFACE_PATH = ROOT / "conformance" / "api_surface.json"
RUST_SRC = ROOT / "crates" / "spectre" / "src"
PY_STUB = ROOT / "bindings" / "python" / "python" / "spectre" / "__init__.pyi"
TS_DTS = ROOT / "bindings" / "typescript" / "index.d.ts"

SCAN_ROOTS = [
    ROOT / "crates",
    ROOT / "bindings",
    ROOT / "docs",
    ROOT / "README.md",
]
SCAN_EXTS = {".rs", ".py", ".pyi", ".ts", ".js", ".md"}
SKIP_DIRS = {"target", "node_modules", "__pycache__", ".git"}


def to_camel(name: str) -> str:
    parts = name.split("_")
    return parts[0] + "".join(p.capitalize() for p in parts[1:])


def load_rust_sources() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(RUST_SRC.rglob("*.rs")))


def extract_brace_blocks(text: str, header_pattern: str) -> list[str]:
    """Extract brace-delimited blocks whose header matches `header_pattern`."""
    blocks: list[str] = []
    for m in re.finditer(header_pattern, text, re.M):
        brace_start = text.find("{", m.end() - 1)
        if brace_start == -1:
            continue
        depth = 0
        i = brace_start
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(text[brace_start + 1 : i])
                    break
            i += 1
    return blocks


def parse_python_classes(py_stub: str) -> dict[str, set[str]]:
    """Return mapping of class name -> set of method/property names defined on that class."""
    tree = ast.parse(py_stub)
    classes: dict[str, set[str]] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            members: set[str] = set()
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    members.add(item.name)
                elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    members.add(item.target.id)
            classes[node.name] = members
    return classes


def check_violation_kinds(
    expected: list[str], rust_report: str, py_stub: str, ts_dts: str, errors: list[str]
) -> None:
    expected_set = set(expected)

    m_rust = re.search(
        r"impl\s+ViolationKind\s*\{.*?fn\s+as_str\b.*?match\s+self\s*\{(.*?)\}",
        rust_report,
        re.S,
    )
    if not m_rust:
        errors.append("Rust: could not locate ViolationKind::as_str in report.rs")
    else:
        rust_kinds = set(re.findall(r'=>\s*"([^"]+)"', m_rust.group(1)))
        if rust_kinds != expected_set:
            errors.append(
                f"Rust ViolationKind::as_str mismatch: got {sorted(rust_kinds)}, expected {sorted(expected_set)}"
            )

    m_py = re.search(r"^ViolationKind\s*=\s*Literal\[([^\]]+)\]", py_stub, re.M)
    if not m_py:
        errors.append("Python: could not locate ViolationKind = Literal[...] in __init__.pyi")
    else:
        py_kinds = set(re.findall(r'"([^"]+)"', m_py.group(1)))
        if py_kinds != expected_set:
            errors.append(
                f"Python ViolationKind mismatch: got {sorted(py_kinds)}, expected {sorted(expected_set)}"
            )

    m_ts = re.search(r"^export\s+type\s+ViolationKind\s*=\s*([^;]+);", ts_dts, re.M)
    if not m_ts:
        errors.append("TypeScript: could not locate export type ViolationKind in index.d.ts")
    else:
        ts_kinds = set(re.findall(r'"([^"]+)"', m_ts.group(1)))
        if ts_kinds != expected_set:
            errors.append(
                f"TypeScript ViolationKind mismatch: got {sorted(ts_kinds)}, expected {sorted(expected_set)}"
            )


def check_parity(surface: dict, errors: list[str]) -> None:
    rust_src = load_rust_sources()
    rust_report = (RUST_SRC / "verify" / "report.rs").read_text(encoding="utf-8")
    rust_smt_proof = (RUST_SRC / "smt" / "proof.rs").read_text(encoding="utf-8")
    rust_smt_types = (RUST_SRC / "smt" / "types.rs").read_text(encoding="utf-8")
    py_stub = PY_STUB.read_text(encoding="utf-8")
    ts_dts = TS_DTS.read_text(encoding="utf-8")

    py_classes = parse_python_classes(py_stub)

    # Scoped Rust type/impl bodies
    rust_verify_report_struct = "\n".join(
        extract_brace_blocks(rust_report, r"^pub\s+struct\s+VerifyReport\b[^{]*\{")
    )
    rust_verify_report_impls = "\n".join(
        extract_brace_blocks(rust_report, r"^impl(?:<[^>]*>)?\s+VerifyReport\b[^{]*\{")
    )
    rust_verify_result_ext_trait = "\n".join(
        extract_brace_blocks(rust_report, r"^pub\s+trait\s+VerifyResultExt\b[^{]*\{")
    )
    rust_smt_report_struct = "\n".join(
        extract_brace_blocks(rust_smt_proof, r"^pub\s+struct\s+SmtReport\b[^{]*\{")
    )
    rust_smt_report_impls = "\n".join(
        extract_brace_blocks(rust_smt_proof, r"^impl\s+SmtReport\b[^{]*\{")
    )
    rust_smt_proof_impls = "\n".join(
        extract_brace_blocks(
            rust_smt_proof + "\n" + rust_smt_types, r"^impl\s+SmtProof\b[^{]*\{"
        )
    )
    rust_system = (RUST_SRC / "system.rs").read_text(encoding="utf-8")
    rust_util_network_mod = (RUST_SRC / "util" / "network.rs").read_text(encoding="utf-8")
    rust_util_concurrency_mod = (RUST_SRC / "util" / "concurrency.rs").read_text(
        encoding="utf-8"
    )
    rust_network_impls = "\n".join(
        extract_brace_blocks(rust_system, r"^impl\s+Network\b[^{]*\{")
    )
    rust_ruleset_impls = "\n".join(
        extract_brace_blocks(rust_src, r"^impl(?:<[^>]*>)?\s+RuleSet\b[^{]*\{")
    )

    # Scoped TypeScript type/class bodies (with explicit inheritance checks)
    ts_lint_report_body = "\n".join(
        extract_brace_blocks(ts_dts, r"^export\s+interface\s+LintReport\b[^{]*\{")
    )
    ts_verify_report_base_body = "\n".join(
        extract_brace_blocks(ts_dts, r"^export\s+interface\s+VerifyReportBase\b[^{]*\{")
    )
    ts_verify_report_ok_body = "\n".join(
        extract_brace_blocks(ts_dts, r"^export\s+interface\s+VerifyReportOk\b[^{]*\{")
    )
    ts_verify_report_fail_body = "\n".join(
        extract_brace_blocks(ts_dts, r"^export\s+interface\s+VerifyReportFail\b[^{]*\{")
    )
    if not re.search(
        r"^export\s+interface\s+VerifyReportBase\b[^{]*\bextends\s+LintReport\b",
        ts_dts,
        re.M | re.S,
    ):
        errors.append("TypeScript: VerifyReportBase must extend LintReport")
    for variant in ("VerifyReportOk", "VerifyReportFail"):
        if not re.search(
            rf"^export\s+interface\s+{variant}\b[^{{]*\bextends\s+VerifyReportBase\b",
            ts_dts,
            re.M | re.S,
        ):
            errors.append(f"TypeScript: {variant} must extend VerifyReportBase")
    ts_verify_report_variants = {
        "VerifyReportOk": "\n".join(
            [ts_lint_report_body, ts_verify_report_base_body, ts_verify_report_ok_body]
        ),
        "VerifyReportFail": "\n".join(
            [ts_lint_report_body, ts_verify_report_base_body, ts_verify_report_fail_body]
        ),
    }
    ts_smt_report_body = "\n".join(
        extract_brace_blocks(
            ts_dts, r"^export\s+(?:declare\s+)?(?:interface|class)\s+SmtReport\b[^{]*\{"
        )
    )
    ts_smt_proof_body = "\n".join(
        extract_brace_blocks(
            ts_dts, r"^export\s+(?:declare\s+)?(?:interface|class)\s+SmtProof\b[^{]*\{"
        )
    )
    ts_smt_ns_body = "\n".join(
        extract_brace_blocks(
            ts_dts, r"^export\s+declare\s+namespace\s+smt\b[^{]*\{"
        )
    )
    ts_machine_body = "\n".join(
        extract_brace_blocks(
            ts_dts, r"^export\s+(?:declare\s+)?class\s+Machine\b[^{]*\{"
        )
    )
    ts_network_body = "\n".join(
        extract_brace_blocks(
            ts_dts, r"^export\s+(?:declare\s+)?class\s+Network\b[^{]*\{"
        )
    )
    ts_util_network_body = "\n".join(
        extract_brace_blocks(
            ts_dts, r"^export\s+interface\s+UtilNetwork\b[^{]*\{"
        )
    )
    ts_util_concurrency_body = "\n".join(
        extract_brace_blocks(
            ts_dts, r"^export\s+interface\s+UtilConcurrency\b[^{]*\{"
        )
    )

    # 1. Public nouns
    for noun in surface["nouns"]["shared"]:
        if not re.search(rf"\bpub\s+(?:struct|enum|trait|type)\s+{noun}\b", rust_src):
            errors.append(f"Rust: missing shared public noun `{noun}`")
        if noun not in py_classes:
            errors.append(f"Python (__init__.pyi): missing shared public noun `{noun}`")
        if not re.search(
            rf"^export\s+(?:declare\s+)?(?:class|interface|type)\s+{noun}\b", ts_dts, re.M
        ):
            errors.append(f"TypeScript (index.d.ts): missing shared public noun `{noun}`")

    for noun in surface["nouns"]["rust_only"]:
        if not re.search(rf"\bpub\s+(?:struct|enum|trait)\s+{noun}\b", rust_src):
            errors.append(f"Rust: missing public noun `{noun}`")

    for noun in surface["nouns"].get("rust_and_python", []):
        if not re.search(rf"\bpub\s+(?:struct|enum|trait)\s+{noun}\b", rust_src):
            errors.append(f"Rust: missing public noun `{noun}`")
        if noun not in py_classes:
            errors.append(f"Python (__init__.pyi): missing public noun `{noun}`")

    for noun in surface["nouns"]["bindings_only"]:
        if noun not in py_classes:
            errors.append(f"Python (__init__.pyi): missing public noun `{noun}`")
        if not re.search(
            rf"^export\s+(?:declare\s+)?(?:class|interface|type)\s+{noun}\b", ts_dts, re.M
        ):
            errors.append(f"TypeScript (index.d.ts): missing public noun `{noun}`")

    # 2. ViolationKind exact string parity
    check_violation_kinds(surface["violation_kinds"], rust_report, py_stub, ts_dts, errors)

    # 3. VerifyReport fields & methods (scoped to VerifyReport; checked on each TS variant)
    py_verify_report = py_classes.get("VerifyReport", set())
    for field in surface["verify_report_fields"]:
        ts_field = to_camel(field)
        if not re.search(rf"\bpub\s+{field}\s*:", rust_verify_report_struct):
            errors.append(f"Rust VerifyReport: missing pub field `{field}`")
        if field not in py_verify_report:
            errors.append(f"Python VerifyReport: missing property `{field}`")
        for variant_name, variant_body in ts_verify_report_variants.items():
            if not re.search(rf"\b{ts_field}\??\s*:", variant_body):
                errors.append(f"TypeScript {variant_name}: missing field `{ts_field}`")

    for method in surface["verify_report_methods"]:
        ts_method = to_camel(method)
        if not re.search(rf"\bpub\s+(?:const\s+)?fn\s+{method}\b", rust_verify_report_impls):
            errors.append(f"Rust VerifyReport: missing pub fn `{method}`")
        if method not in py_verify_report:
            errors.append(f"Python VerifyReport: missing method `{method}`")
        for variant_name, variant_body in ts_verify_report_variants.items():
            if not re.search(rf"\b{ts_method}\s*(?:<[^\n]*>)?\s*(?:\(|:)", variant_body):
                errors.append(f"TypeScript {variant_name}: missing member `{ts_method}`")

    # 4. Rust VerifyResultExt methods (scoped to VerifyResultExt)
    for method in surface["rust_verify_result_ext_methods"]:
        if not re.search(rf"\bfn\s+{method}\(self\)", rust_verify_result_ext_trait):
            errors.append(f"Rust VerifyResultExt: missing method `{method}`")

    # 5. SmtReport fields & methods (scoped to SmtReport)
    py_smt_report = py_classes.get("SmtReport", set())
    for field in surface["smt_report_fields"]:
        ts_field = to_camel(field)
        if not re.search(rf"\bpub\s+{field}\s*:", rust_smt_report_struct):
            errors.append(f"Rust SmtReport: missing pub field `{field}`")
        if field not in py_smt_report:
            errors.append(f"Python SmtReport: missing property `{field}`")
        if not re.search(rf"\b{ts_field}\??\s*:", ts_smt_report_body):
            errors.append(f"TypeScript SmtReport: missing field `{ts_field}`")

    for method in surface["smt_report_methods"]:
        ts_method = to_camel(method)
        if not re.search(rf"\bpub\s+fn\s+{method}\b", rust_smt_report_impls):
            errors.append(f"Rust SmtReport: missing pub fn `{method}`")
        if method not in py_smt_report:
            errors.append(f"Python SmtReport: missing method `{method}`")
        if not re.search(rf"\b{ts_method}\s*(?:<[^\n]*>)?\s*\(", ts_smt_report_body):
            errors.append(f"TypeScript SmtReport: missing method `{ts_method}`")

    # 6. SmtProof methods (scoped to SmtProof)
    py_smt_proof = py_classes.get("SmtProof", set())
    for method in surface["smt_proof_methods"]:
        ts_method = to_camel(method)
        if not re.search(rf"\bpub\s+fn\s+{method}\b", rust_smt_proof_impls):
            errors.append(f"Rust SmtProof: missing pub fn `{method}`")
        if method not in py_smt_proof:
            errors.append(f"Python SmtProof: missing method `{method}`")
        if not re.search(rf"^\s*(?:static\s+)?{ts_method}\s*[<(]", ts_smt_proof_body, re.M):
            errors.append(f"TypeScript SmtProof: missing method `{ts_method}`")

    # 6b. Dual-mode SMT types (`smt::I64`, `smt::U64`, `smt::Bool`, `smt::Enum`, `smt::Step`, ...)
    py_smt_ns = py_classes.get("smt", set())
    # Also include simple `Name = _SmtName` assignments inside `class smt:`
    py_tree = ast.parse(py_stub)
    for node in py_tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "smt":
            for item in node.body:
                if isinstance(item, ast.Assign):
                    for target in item.targets:
                        if isinstance(target, ast.Name):
                            py_smt_ns.add(target.id)
    for smt_type in surface.get("smt_types", []):
        if not re.search(rf"\bpub\s+struct\s+{smt_type}\b", rust_smt_types):
            errors.append(f"Rust smt: missing pub struct `{smt_type}`")
        if smt_type not in py_smt_ns:
            errors.append(f"Python smt: missing dual-mode type `{smt_type}`")
        if not re.search(
            rf"\bexport\s+(?:interface|class|const)\s+{smt_type}\b", ts_smt_ns_body
        ):
            errors.append(f"TypeScript smt: missing dual-mode type `{smt_type}`")

    # 6c. Network methods (scoped to Network)
    py_network = py_classes.get("Network", set())
    for method in surface.get("network_methods", []):
        ts_method = to_camel(method)
        if not re.search(rf"\bpub\s+(?:const\s+)?fn\s+{method}\b", rust_network_impls):
            errors.append(f"Rust Network: missing pub fn `{method}`")
        if method not in py_network:
            errors.append(f"Python Network: missing method `{method}`")
        if not re.search(rf"^\s*(?:static\s+)?{ts_method}\s*[<(]", ts_network_body, re.M):
            errors.append(f"TypeScript Network: missing method `{ts_method}`")

    # 6d. util.network presets (scoped to util::network / _UtilNetwork / UtilNetwork)
    py_util_network = py_classes.get("_UtilNetwork", set())
    for method in surface.get("util_network_methods", []):
        ts_method = to_camel(method)
        if not re.search(rf"\bpub\s+(?:const\s+)?fn\s+{method}\b", rust_util_network_mod):
            errors.append(f"Rust util::network: missing pub fn `{method}`")
        if method not in py_util_network:
            errors.append(f"Python util.network: missing method `{method}`")
        if not re.search(rf"^\s*{ts_method}\s*[<(]", ts_util_network_body, re.M):
            errors.append(f"TypeScript util.network: missing method `{ts_method}`")

    # 6e. util.concurrency helpers (scoped to util::concurrency / _UtilConcurrency / UtilConcurrency)
    py_util_concurrency = py_classes.get("_UtilConcurrency", set())
    for method in surface.get("util_concurrency_methods", []):
        ts_method = to_camel(method)
        if not re.search(rf"\bpub\s+(?:const\s+)?fn\s+{method}\b", rust_util_concurrency_mod):
            errors.append(f"Rust util::concurrency: missing pub fn `{method}`")
        if method not in py_util_concurrency:
            errors.append(f"Python util.concurrency: missing method `{method}`")
        if not re.search(rf"^\s*{ts_method}\s*[<(]", ts_util_concurrency_body, re.M):
            errors.append(f"TypeScript util.concurrency: missing method `{ts_method}`")

    # 7. Rule methods (scoped to RuleSet in Rust, Machine in Python/TypeScript)
    py_machine = py_classes.get("Machine", set())
    for method in surface["rule_methods"]:
        ts_method = to_camel(method)
        if not re.search(rf"\bpub\s+fn\s+{method}\b", rust_ruleset_impls):
            errors.append(f"Rust RuleSet: missing pub fn `{method}`")
        if method not in py_machine:
            errors.append(f"Python Machine: missing method `{method}`")
        if not re.search(rf"^\s*{ts_method}\s*[<(]", ts_machine_body, re.M):
            errors.append(f"TypeScript Machine: missing method `{ts_method}`")


def iter_scan_files() -> list[Path]:
    files: list[Path] = []
    for root in SCAN_ROOTS:
        if root.is_file():
            files.append(root)
            continue
        if not root.exists():
            continue
        for p in sorted(root.rglob("*")):
            if any(part in SKIP_DIRS for part in p.relative_to(ROOT).parts):
                continue
            if p.is_file() and p.suffix in SCAN_EXTS:
                files.append(p)
    return files


def check_banned_terms(banned: list[str], errors: list[str]) -> None:
    pattern = re.compile("|".join(re.escape(term) for term in banned))
    for path in iter_scan_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = pattern.search(line)
            if m:
                rel = path.relative_to(ROOT)
                errors.append(
                    f"Banned term `{m.group(0)}` found in {rel}:{lineno}: {line.strip()}"
                )

    # Also block class-scoped reintroduction of retired `Class.member` declarations.
    rust_src = load_rust_sources()
    py_init = ROOT / "bindings" / "python" / "python" / "spectre" / "__init__.py"
    ts_js = ROOT / "bindings" / "typescript" / "index.js"
    py_files = [
        (PY_STUB, parse_python_classes(PY_STUB.read_text(encoding="utf-8"))),
        (py_init, parse_python_classes(py_init.read_text(encoding="utf-8"))),
    ]
    ts_files = [
        (TS_DTS, TS_DTS.read_text(encoding="utf-8")),
        (ts_js, ts_js.read_text(encoding="utf-8")),
    ]
    for term in banned:
        if "." not in term:
            continue
        cls_name, member = term.split(".", 1)
        if not cls_name or not cls_name[0].isupper():
            continue
        # Rust struct fields and impl methods on `cls_name`
        rust_cls_bodies = "\n".join(
            extract_brace_blocks(
                rust_src,
                rf"^(?:pub\s+struct|impl(?:<[^>]*>)?)\s+{re.escape(cls_name)}\b[^{{]*\{{",
            )
        )
        if re.search(rf"\bpub\s+(?:fn\s+)?{re.escape(member)}\b", rust_cls_bodies):
            errors.append(f"Banned member `{term}` declared in Rust `{cls_name}`")
        for path, classes in py_files:
            if member in classes.get(cls_name, set()):
                errors.append(
                    f"Banned member `{term}` declared in {path.relative_to(ROOT)}"
                )
        ts_member = to_camel(member)
        for path, text in ts_files:
            cls_bodies = "\n".join(
                extract_brace_blocks(
                    text,
                    rf"^(?:export\s+)?(?:declare\s+)?(?:class|interface)\s+{re.escape(cls_name)}\w*\b[^{{]*\{{",
                )
            )
            if re.search(
                rf"^\s*(?:readonly\s+|async\s+)?{re.escape(ts_member)}\??\s*(?:[:<(])",
                cls_bodies,
                re.M,
            ):
                errors.append(
                    f"Banned member `{term}` declared in {path.relative_to(ROOT)}"
                )


def main() -> int:
    surface = json.loads(SURFACE_PATH.read_text(encoding="utf-8"))
    errors: list[str] = []
    check_parity(surface, errors)
    check_banned_terms(surface["banned_terms"], errors)

    if errors:
        print(f"API parity / banned-term check FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"API parity & banned-term check PASSED "
        f"({len(surface['nouns']['shared'])} shared nouns, "
        f"{len(surface['rule_methods'])} rule methods, "
        f"{len(surface['banned_terms'])} banned terms checked)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
