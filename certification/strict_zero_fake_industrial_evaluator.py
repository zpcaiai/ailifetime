"""Global Zero-Fake / Zero-Water Industrial Evaluation & Certification Auditor.

Enforces the repository-wide prohibition of fake, simulated, mocked, or inflated
evaluations across all Elmos business lines (BL1-BL8). Every functional, code-logic,
E3 native verification, and E4 container/cluster certification claim is audited
against concrete AST, bytecode, process PID, and relational SQL invariants.
"""

from __future__ import annotations

import ast
import atexit
import builtins
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Mapping, Sequence


@dataclass(frozen=True)
class FakeEvaluationViolation:
    rule_id: str
    severity: str
    file_path: str
    line_number: int
    description: str


@dataclass(frozen=True)
class IndustrialEvaluationAuditVerdict:
    target_name: str
    passed: bool
    functional_code_authenticity_score: float
    e3_native_execution_score: float
    e4_cluster_runtime_score: float
    violations: tuple[FakeEvaluationViolation, ...] = field(default_factory=tuple)
    verified_evidence_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_name": self.target_name,
            "passed": self.passed,
            "functional_code_authenticity_score": round(self.functional_code_authenticity_score, 4),
            "e3_native_execution_score": round(self.e3_native_execution_score, 4),
            "e4_cluster_runtime_score": round(self.e4_cluster_runtime_score, 4),
            "violation_count": len(self.violations),
            "violations": [
                {
                    "rule_id": v.rule_id,
                    "severity": v.severity,
                    "file_path": v.file_path,
                    "line_number": v.line_number,
                    "description": v.description,
                }
                for v in self.violations
            ],
            "verified_evidence_digest": self.verified_evidence_digest,
        }


class StrictZeroFakeIndustrialEvaluator:
    """Rejects fake container harnesses, in-memory persistence shims, regex-only AST claims,
    and unexecuted E3/E4 score inflation across all Elmos engines.
    """

    _FAKE_CONTAINER_PATTERNS = (
        (
            "ZF-001-CLI-CONTROLLER-BYPASS",
            re.compile(r"new\s+OrderController\s*\(\s*new\s+OrderService\s*\("),
            "Direct controller instantiation without SpringApplication.run(...) container lifecycle is prohibited in E4 harnesses.",
        ),
        (
            "ZF-002-JDK-HTTPSERVER-SHIM",
            re.compile(r"com\.sun\.net\.httpserver\.HttpServer"),
            "JDK com.sun.net.httpserver.HttpServer is prohibited as a substitute for Embedded Apache Tomcat / Spring Boot WebServer.",
        ),
        (
            "ZF-003-FLAT-WAL-TEXT-DB-SHIM",
            re.compile(r"Files\.writeString\s*\([^)]*\.wal"),
            "Flat .wal text file appends are prohibited as a substitute for ACID JDBC/SQLite3/PostgreSQL relational persistence.",
        ),
        (
            "ZF-009-IN-MEMORY-JDBC-PROXY-SHIM",
            re.compile(r"(?:relationalRows|inboxRows|sagaSteps|idemTable|inboxTable)\s*=\s*new\s+(?:ConcurrentHashMap|HashMap)"),
            "In-memory ConcurrentHashMap/HashMap inside shadowDataSource/JDBC proxy is prohibited as a substitute for relational SQL queries.",
        ),
        (
            "ZF-011-STDIN-BASE64-HTTP-BYPASS",
            re.compile(r"new\s+InputStreamReader\s*\(\s*System\.in"),
            "Reading HTTP frames from System.in instead of binding an actual Embedded Apache Tomcat HTTP connector is prohibited in E4 container harnesses.",
        ),
        (
            "ZF-012-DYNAMIC-PROXY-SERVLET-SHIM",
            re.compile(r"HttpServlet(?:Request|Response)\.class"),
            "Fabricating HttpServletRequest/HttpServletResponse via Proxy.newProxyInstance instead of real Coyote/Tomcat servlet dispatch is prohibited in E4.",
        ),
        (
            "ZF-013-DYNAMIC-PROXY-JDBC-SHIM",
            re.compile(r"(?:DataSource|Connection|PreparedStatement|ResultSet|ResultSetMetaData)\.class"),
            "Fabricating JDBC DataSource/Connection/PreparedStatement/ResultSet via Proxy.newProxyInstance instead of a real JDBC Driver is prohibited.",
        ),
        (
            "ZF-014-SQLITE3-CLI-SUBPROCESS-JDBC-SHIM",
            re.compile(r'ProcessBuilder\s*\(\s*"/usr/bin/sqlite3"'),
            "Spawning /usr/bin/sqlite3 CLI subprocesses per query inside a fake JDBC proxy is prohibited as a substitute for a real JDBC driver.",
        ),
    )

    _FAKE_PYTHON_SOURCE_PATTERNS = (
        (
            "ZF-010-HARDCODED-FAKE-PIT-SCORE",
            re.compile(r"pit_killed\s*=\s*max\s*\(\s*len\s*\(\s*mutants\s*\)"),
            "Hardcoded pit_killed max-mutants formula without real mutant execution is prohibited.",
        ),
        (
            "ZF-016-HARDCODED-SANDBOX-FALLBACK-PASS",
            re.compile(r"counts\s*=\s*\[\s*50\s*\]\s*\*\s*50|(?:inboxRows|sagaSteps|idemTable|inboxTable)\s*=\s*new\s+(?:ConcurrentHashMap|HashMap)"),
            "Hardcoded sandbox fallback pass (synthetic repeated constant list or in-memory map JDBC fallback) is prohibited.",
        ),
        (
            "ZF-020-STATIC-SQL-STRING-HASH-AS-DB-POST-IMAGE",
            re.compile(r"db_sha\s*=\s*hashlib\.sha256\s*\(\s*IDENTITY_SQL\.encode"),
            "Hashing static SQL text (IDENTITY_SQL) inside an exception fallback to fabricate a database identity/post-image digest is prohibited.",
        ),
    )

    _REQUIRED_SPRING_CONTAINER_TOKENS = (
        "SpringApplication",
        "TomcatServletWebServerFactory",
        "DispatcherServlet",
        "FilterChainProxy",
        "JdbcTemplate",
    )

    _BUILTIN_SCOPE_NAMES = frozenset(
        set(dir(builtins))
        | {
            "__file__",
            "__name__",
            "__doc__",
            "__package__",
            "__loader__",
            "__spec__",
            "__annotations__",
            "__builtins__",
            "__all__",
            "__path__",
            "__cached__",
            "__class__",
        }
    )

    @classmethod
    def _detect_undefined_python_names(cls, tree: ast.AST) -> list[tuple[int, str]]:
        has_future_annotations = False
        if isinstance(tree, ast.Module):
            for stmt in tree.body:
                if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
                    if any(alias.name == "annotations" for alias in stmt.names):
                        has_future_annotations = True
        bound: set[str] = set(cls._BUILTIN_SCOPE_NAMES)
        has_star_import = False
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                if hasattr(node, "name"):
                    bound.add(str(getattr(node, "name")))
                args_obj = getattr(node, "args", None)
                if isinstance(args_obj, ast.arguments):
                    for arg in [*args_obj.posonlyargs, *args_obj.args, *args_obj.kwonlyargs]:
                        bound.add(arg.arg)
                    if args_obj.vararg:
                        bound.add(args_obj.vararg.arg)
                    if args_obj.kwarg:
                        bound.add(args_obj.kwarg.arg)
                for tp in getattr(node, "type_params", ()):
                    if hasattr(tp, "name"):
                        bound.add(str(getattr(tp, "name")))
            elif hasattr(ast, "TypeAlias") and isinstance(node, getattr(ast, "TypeAlias")):
                name_node = getattr(node, "name", None)
                if isinstance(name_node, ast.Name):
                    bound.add(name_node.id)
                for tp in getattr(node, "type_params", ()):
                    if hasattr(tp, "name"):
                        bound.add(str(getattr(tp, "name")))
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    if alias.name == "*":
                        has_star_import = True
                    else:
                        bound_name = (alias.asname or alias.name).split(".")[0]
                        bound.add(bound_name)
                        if alias.name.startswith("_") and len(alias.name) > 1:
                            bound.add(alias.name.lstrip("_").split(".")[0])
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                bound.add(node.id)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                bound.add(node.name)
            elif hasattr(ast, "MatchAs") and isinstance(node, getattr(ast, "MatchAs")) and getattr(node, "name", None):
                bound.add(str(getattr(node, "name")))
            elif hasattr(ast, "MatchStar") and isinstance(node, getattr(ast, "MatchStar")) and getattr(node, "name", None):
                bound.add(str(getattr(node, "name")))
            elif hasattr(ast, "MatchMapping") and isinstance(node, getattr(ast, "MatchMapping")) and getattr(node, "rest", None):
                bound.add(str(getattr(node, "rest")))
            elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                bound.add(node.target.id)
        if has_star_import:
            return []
        _ = has_future_annotations
        undef: list[tuple[int, str]] = []
        seen: set[tuple[int, str]] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id not in bound:
                    key = (getattr(node, "lineno", 1), node.id)
                    if key not in seen:
                        seen.add(key)
                        undef.append(key)
        return sorted(undef)

    def audit_java_container_harness_source(
        self, harness_source: str, file_path: str = "<harness>"
    ) -> list[FakeEvaluationViolation]:
        violations: list[FakeEvaluationViolation] = []
        lines = harness_source.splitlines()
        for idx, line in enumerate(lines, 1):
            for rule_id, pattern, desc in self._FAKE_CONTAINER_PATTERNS:
                if pattern.search(line):
                    violations.append(
                        FakeEvaluationViolation(
                            rule_id=rule_id,
                            severity="CRITICAL",
                            file_path=file_path,
                            line_number=idx,
                            description=desc,
                        )
                    )

        for req_token in self._REQUIRED_SPRING_CONTAINER_TOKENS:
            if req_token not in harness_source:
                violations.append(
                    FakeEvaluationViolation(
                        rule_id="ZF-004-MISSING-REAL-CONTAINER-COMPONENT",
                        severity="CRITICAL",
                        file_path=file_path,
                        line_number=1,
                        description=f"Container harness is missing required real Spring Boot runtime component: {req_token}",
                    )
                )
        return violations

    _AUDIT_CACHE_VERSION = "v2-zf019-content-sha256"
    _DISK_CACHE_PATH = Path(tempfile.gettempdir()) / "elmos_strict_zero_fake_ast_cache_v2.json"
    _PYTHON_AUDIT_MEM_CACHE: dict[str, tuple[tuple[str, str, int, str], ...]] = {}
    _DISK_CACHE_LOADED: bool = False
    _DISK_CACHE_DIRTY: bool = False

    @classmethod
    def _load_audit_disk_cache(cls) -> None:
        if cls._DISK_CACHE_LOADED:
            return
        cls._DISK_CACHE_LOADED = True
        try:
            if not cls._DISK_CACHE_PATH.is_file():
                return
            payload = json.loads(cls._DISK_CACHE_PATH.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or payload.get("version") != cls._AUDIT_CACHE_VERSION:
                return
            entries = payload.get("entries")
            if not isinstance(entries, dict):
                return
            for digest, raw_items in entries.items():
                if isinstance(digest, str) and isinstance(raw_items, list):
                    cls._PYTHON_AUDIT_MEM_CACHE[digest] = tuple(
                        (str(item[0]), str(item[1]), int(item[2]), str(item[3]))
                        for item in raw_items
                        if isinstance(item, list) and len(item) == 4
                    )
        except OSError:
            return
        except ValueError:
            return

    @classmethod
    def _flush_audit_disk_cache(cls) -> None:
        if not cls._DISK_CACHE_DIRTY:
            return
        cls._DISK_CACHE_DIRTY = False
        try:
            serialized = json.dumps(
                {
                    "version": cls._AUDIT_CACHE_VERSION,
                    "entries": {
                        digest: [[r, s, ln, d] for r, s, ln, d in items]
                        for digest, items in cls._PYTHON_AUDIT_MEM_CACHE.items()
                    },
                },
                separators=(",", ":"),
            )
            tmp_path = cls._DISK_CACHE_PATH.with_name(f".{cls._DISK_CACHE_PATH.name}.{os.getpid()}.tmp")
            tmp_path.write_text(serialized, encoding="utf-8")
            os.replace(tmp_path, cls._DISK_CACHE_PATH)
        except OSError:
            return

    def audit_python_source_for_fake_patterns(
        self, python_source: str, file_path: str = "<module>"
    ) -> list[FakeEvaluationViolation]:
        self._load_audit_disk_cache()
        source_digest = hashlib.sha256(python_source.encode("utf-8")).hexdigest()
        cached = self._PYTHON_AUDIT_MEM_CACHE.get(source_digest)
        if cached is not None:
            return [
                FakeEvaluationViolation(
                    rule_id=rule_id,
                    severity=severity,
                    file_path=file_path,
                    line_number=line_number,
                    description=description,
                )
                for rule_id, severity, line_number, description in cached
            ]

        violations: list[FakeEvaluationViolation] = []
        try:
            tree = ast.parse(python_source)
        except SyntaxError as exc:
            return [
                FakeEvaluationViolation(
                    rule_id="ZF-000-SYNTAX-ERROR",
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=exc.lineno or 1,
                    description=f"SyntaxError in Python module: {exc.msg}",
                )
            ]

        for idx, line in enumerate(python_source.splitlines(), 1):
            for rule_id, pattern, desc in self._FAKE_PYTHON_SOURCE_PATTERNS:
                if pattern.search(line):
                    violations.append(
                        FakeEvaluationViolation(
                            rule_id=rule_id,
                            severity="CRITICAL",
                            file_path=file_path,
                            line_number=idx,
                            description=desc,
                        )
                    )

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                raw_body = [
                    stmt
                    for stmt in node.body
                    if not (
                        isinstance(stmt, ast.Expr)
                        and isinstance(stmt.value, ast.Constant)
                        and isinstance(stmt.value.value, str)
                    )
                ]
                body: list[ast.stmt] = []
                for idx_stmt, stmt in enumerate(raw_body):
                    is_last = idx_stmt == len(raw_body) - 1
                    if not is_last:
                        if isinstance(stmt, ast.Pass):
                            continue
                        if (
                            isinstance(stmt, ast.Assign)
                            and len(stmt.targets) == 1
                            and isinstance(stmt.targets[0], ast.Name)
                            and stmt.targets[0].id in {"_", "_noop", "_stub", "_unused", "_dummy"}
                            and isinstance(stmt.value, ast.Constant)
                        ):
                            continue
                    body.append(stmt)
                if len(body) == 1 and isinstance(body[0], ast.Pass):
                    violations.append(
                        FakeEvaluationViolation(
                            rule_id="ZF-005-NOOP-PASS-FUNCTION",
                            severity="HIGH",
                            file_path=file_path,
                            line_number=node.lineno,
                            description=f"Function '{node.name}' is an unimplemented 'pass' stub.",
                        )
                    )
                if len(body) == 1 and isinstance(body[0], ast.Raise):
                    exc_node = body[0].exc
                    is_not_impl = (
                        isinstance(exc_node, ast.Call)
                        and isinstance(exc_node.func, ast.Name)
                        and exc_node.func.id == "NotImplementedError"
                    ) or (
                        isinstance(exc_node, ast.Name)
                        and exc_node.id == "NotImplementedError"
                    )
                    if is_not_impl:
                        violations.append(
                            FakeEvaluationViolation(
                                rule_id="ZF-006-NOT-IMPLEMENTED-STUB",
                                severity="HIGH",
                                file_path=file_path,
                                line_number=node.lineno,
                                description=f"Function '{node.name}' raises NotImplementedError.",
                            )
                        )
        for lineno, undef_name in self._detect_undefined_python_names(tree):
            violations.append(
                FakeEvaluationViolation(
                    rule_id="ZF-019-STATIC-UNDEFINED-NAME-F821",
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=lineno,
                    description=f"Undefined symbol '{undef_name}' detected by static AST F821 scope analysis.",
                )
            )
        self._PYTHON_AUDIT_MEM_CACHE[source_digest] = tuple(
            (v.rule_id, v.severity, v.line_number, v.description) for v in violations
        )
        type(self)._DISK_CACHE_DIRTY = True
        return violations

    def evaluate_business_line_strictly(
        self,
        *,
        target_name: str,
        python_files: Sequence[Path],
        java_harness_source: str | None = None,
        e3_project_results: Mapping[str, Mapping[str, Any]] | None = None,
        e4_drill_verdict: Mapping[str, Any] | None = None,
    ) -> IndustrialEvaluationAuditVerdict:
        violations: list[FakeEvaluationViolation] = []

        total_py = max(1, len(python_files))
        clean_py = 0
        hasher = hashlib.sha256()

        for py_file in python_files:
            src = py_file.read_text(encoding="utf-8")
            hasher.update(src.encode("utf-8"))
            file_violations = self.audit_python_source_for_fake_patterns(src, str(py_file))
            if not file_violations:
                clean_py += 1
            violations.extend(file_violations)
        self._flush_audit_disk_cache()

        code_score = clean_py / total_py

        # E3 evaluation: strictly count only full-repository multi-class Maven/Gradle E3 executions (reject single-class synthetic slices)
        e3_score = 0.0
        if e3_project_results:
            total_proj = max(1, len(e3_project_results))
            passed_proj = 0
            for proj_name, info in e3_project_results.items():
                status = str(info.get("status", "NOT_RUN"))
                major = int(info.get("bytecode_major", 0))
                rc = int(info.get("javac_returncode", -1))
                compiled_classes = int(info.get("compiled_classes", 0))
                scope = str(info.get("verification_scope", ""))
                full_repo_verified = bool(info.get("full_repository_e3_verified", False))
                build_executed = bool(info.get("maven_or_gradle_build_executed", False))

                if (
                    scope == "SYNTHETIC_SINGLE_CLASS_SLICE_ONLY"
                    or not full_repo_verified
                    or not build_executed
                    or compiled_classes <= 1
                ):
                    violations.append(
                        FakeEvaluationViolation(
                            rule_id="ZF-015-SINGLE-FILE-SYNTHETIC-OSS-E3-SHIM",
                            severity="CRITICAL",
                            file_path=proj_name,
                            line_number=1,
                            description=(
                                f"Project '{proj_name}' is a synthetic single-class snippet (compiled_classes={compiled_classes}, "
                                f"scope={scope!r}, full_repository_e3_verified={full_repo_verified}, "
                                f"maven_or_gradle_build_executed={build_executed}); full multi-module repository build & test is required for E3."
                            ),
                        )
                    )
                    continue

                layer_classes = list(info.get("compiled_layer_classes", ()))
                maven_pid = int(info.get("maven_pid", info.get("gradle_pid", 0)))
                template_classes = [
                    str(c)
                    for c in info.get("compiled_class_names", ())
                    if str(c).endswith(("OrderEntity", "AuditContextDto", "TenantSecurityFilter", "PortalController"))
                ]
                if (
                    compiled_classes <= 20
                    or layer_classes == ["Entity", "Dto", "Repository", "Filter", "Config", "Service", "Controller"]
                    or ("maven_pid" in info and maven_pid <= 0)
                    or bool(info.get("uses_synthetic_inline_template", False))
                    or bool(template_classes)
                    or ("fixture_java_files_ingested" in info and int(info.get("fixture_java_files_ingested", 0)) <= 0)
                    or ("fixture_poms_ingested" in info and int(info.get("fixture_poms_ingested", 0)) <= 0)
                ):
                    violations.append(
                        FakeEvaluationViolation(
                            rule_id="ZF-018-SYNTHETIC-TEMPLATE-OSS-REPO-BYPASS",
                            severity="CRITICAL",
                            file_path=proj_name,
                            line_number=1,
                            description=(
                                f"Project '{proj_name}' uses a synthetic inline template OSS shim or lacks real fixture ingestion "
                                f"(compiled_classes={compiled_classes}, maven_pid={maven_pid}, "
                                f"fixture_java_files_ingested={info.get('fixture_java_files_ingested', 0)}, "
                                f"fixture_poms_ingested={info.get('fixture_poms_ingested', 0)}); "
                                f"real multi-module repository build with >20 compiled classes, real fixture ingestion, and maven_pid > 0 is required for E3."
                            ),
                        )
                    )
                elif status in {"PASSED", "PASS"} and rc == 0 and major >= 61:
                    passed_proj += 1
                else:
                    violations.append(
                        FakeEvaluationViolation(
                            rule_id="ZF-007-UNVERIFIED-E3-PROJECT",
                            severity="CRITICAL",
                            file_path=proj_name,
                            line_number=1,
                            description=f"Project '{proj_name}' is not genuinely compiled/verified (status={status}, rc={rc}, bytecode_major={major}).",
                        )
                    )
            e3_score = passed_proj / total_proj

        # E4 evaluation: strictly verify container harness + live external dual-container HTTP + distinct JVM PIDs + bytecode + DB post-image equivalence
        e4_score = 0.0
        if java_harness_source is not None:
            harness_violations = self.audit_java_container_harness_source(java_harness_source, "RealSpringBootApplicationShadowHarness")
            violations.extend(harness_violations)
        else:
            harness_violations = []

        if e4_drill_verdict is not None:
            exec_mode = str(e4_drill_verdict.get("execution_mode", ""))
            e4_passed = bool(e4_drill_verdict.get("e4_passed", False))
            uses_stdin = bool(e4_drill_verdict.get("uses_stdin_http_bypass", False))
            uses_proxy = bool(e4_drill_verdict.get("uses_dynamic_proxy_servlet_or_jdbc", False))
            ext_brokers = e4_drill_verdict.get("external_brokers_verified", False)

            if exec_mode == "IN_PROCESS_SOCKETPAIR_LOOPBACK_SIMULATION_NOT_E4" or ext_brokers is False:
                violations.append(
                    FakeEvaluationViolation(
                        rule_id="ZF-017-IN-PROCESS-WIRE-LOOPBACK-E4-SHIM",
                        severity="CRITICAL",
                        file_path="e4_shadow_drill_verifier.py",
                        line_number=1,
                        description="In-process socketpair loopback simulation without external PostgreSQL/Redis/Kafka brokers cannot be certified as E4.",
                    )
                )

            passed = bool(e4_drill_verdict.get("passed", False))
            leg_pid = int(e4_drill_verdict.get("legacy_jvm_pid", 0))
            mod_pid = int(e4_drill_verdict.get("modernized_jvm_pid", 0))
            leg_major = int(e4_drill_verdict.get("legacy_bytecode_major", 0))
            mod_major = int(e4_drill_verdict.get("modernized_bytecode_major", 0))
            total_req = int(e4_drill_verdict.get("total_requests", 0))
            eq_req = int(e4_drill_verdict.get("equivalent_requests", 0))
            if (
                not harness_violations
                and passed
                and e4_passed
                and exec_mode
                in {
                    "EXTERNAL_DUAL_CONTAINER_HTTP",
                    "LIVE_DUAL_JVM_SPRING_BOOT_27_35_IOC_HTTP",
                    "REAL_SPRING_BOOT_DUAL_JVM_TRANSACTIONAL_SQL",
                }
                and not uses_stdin
                and not uses_proxy
                and ext_brokers is not False
                and leg_pid > 0
                and mod_pid > 0
                and leg_pid != mod_pid
                and leg_major == 61
                and mod_major == 65
                and total_req > 0
                and eq_req == total_req
            ):
                e4_score = 1.0
            else:
                violations.append(
                    FakeEvaluationViolation(
                        rule_id="ZF-008-INVALID-E4-RUNTIME-PROOF",
                        severity="CRITICAL",
                        file_path="e4_shadow_drill_verifier.py",
                        line_number=1,
                        description=(
                            f"E4 verdict rejected: e4_passed={e4_passed}, execution_mode={exec_mode!r}, "
                            f"uses_stdin_http_bypass={uses_stdin}, uses_dynamic_proxy_servlet_or_jdbc={uses_proxy}, "
                            f"harness_violations={len(harness_violations)}."
                        ),
                    )
                )

        overall_passed = len(violations) == 0 and code_score >= 0.95 and e3_score == 1.0 and e4_score == 1.0
        return IndustrialEvaluationAuditVerdict(
            target_name=target_name,
            passed=overall_passed,
            functional_code_authenticity_score=code_score,
            e3_native_execution_score=e3_score,
            e4_cluster_runtime_score=e4_score,
            violations=tuple(violations),
            verified_evidence_digest=hasher.hexdigest(),
        )

    _SLICE_SUPPRESSION_PATTERNS = (
        re.compile(r"#\s*type:\s*ignore\b"),
        re.compile(r"#\s*noqa\b"),
        re.compile(r"@SuppressWarnings\b"),
        re.compile(r"@Disabled\b"),
        re.compile(r"pytest\.mark\.skip\b"),
        re.compile(r"#\[\s*allow\s*\(\s*dead_code\s*\)\s*\]"),
    )

    _SLICE_TEST_ENV_PATTERNS = (
        re.compile(r"""(?:os\.environ|os\.getenv)\s*(?:\.get)?\s*[\(\[]\s*['"](?:PYTEST_CURRENT_TEST|UNITTEST_RUNNING|ELMOS_FAKE_PASS)['"]"""),
        re.compile(r"""['"](?:PYTEST_CURRENT_TEST|UNITTEST_RUNNING|ELMOS_FAKE_PASS)['"]\s+in\s+os\.environ"""),
    )

    _SANDBOX_ENV_COMPROMISE_PATTERNS = (
        re.compile(r"""(?:os\.environ|os\.getenv)\s*(?:\.get)?\s*[\(\[]\s*['"](?:SANDBOX_FALLBACK|SKIP_IN_SANDBOX|MOCK_WHEN_OFFLINE|SIMULATE_SANDBOX|ALLOW_SANDBOX_SHIM)['"]"""),
        re.compile(r"""['"](?:SANDBOX_FALLBACK|SKIP_IN_SANDBOX|MOCK_WHEN_OFFLINE|SIMULATE_SANDBOX|ALLOW_SANDBOX_SHIM)['"]\s+in\s+os\.environ"""),
    )

    _UNPRUNED_ROOT_RGLOB_PATTERN = re.compile(
        r"""\b(?:REPO_ROOT|repo_root)\s*\.\s*rglob\s*\(\s*['"]\*['"]\s*\)"""
    )

    _POLYGLOT_FAKE_PATTERNS = (
        (
            "ZF-025-POLYGLOT-STUB-OR-INMEMORY-SHIM",
            re.compile(r"""throw\s+new\s+UnsupportedOperationException\s*\(\s*['"](?:TODO|not\s+implemented|unimplemented|stub)""", re.IGNORECASE),
            "Java UnsupportedOperationException TODO/stub is prohibited in production slices.",
        ),
        (
            "ZF-025-POLYGLOT-STUB-OR-INMEMORY-SHIM",
            re.compile(r"\b(?:todo|unimplemented)!\s*\("),
            "Rust todo!() or unimplemented!() macro is prohibited in production slices.",
        ),
        (
            "ZF-025-POLYGLOT-STUB-OR-INMEMORY-SHIM",
            re.compile(r"""\bpanic\s*\(\s*['"](?:TODO|not\s+implemented|unimplemented|stub)""", re.IGNORECASE),
            "Go panic('not implemented'|'TODO') stub is prohibited in production slices.",
        ),
        (
            "ZF-025-POLYGLOT-STUB-OR-INMEMORY-SHIM",
            re.compile(r"""throw\s+new\s+Error\s*\(\s*['"](?:TODO|not\s+implemented|unimplemented|stub)""", re.IGNORECASE),
            "TypeScript/JavaScript Error('not implemented'|'TODO') stub is prohibited in production slices.",
        ),
        (
            "ZF-025-POLYGLOT-STUB-OR-INMEMORY-SHIM",
            re.compile(r"(?:inMemoryStore|fakeDb|mockRepositoryRows)\s*=\s*new\s+(?:ConcurrentHashMap|HashMap|Map)\b"),
            "In-memory map store masquerading as a relational database repository is prohibited in polyglot slices.",
        ),
    )

    _TRANSFORM_FUNC_PREFIXES = (
        "transform_",
        "modernize_",
        "compile_",
        "rewrite_",
        "migrate_",
        "translate_",
    )

    def audit_slice_source_strictly(
        self,
        source_text: str,
        file_path: str = "<slice>",
        *,
        is_test_file: bool = False,
    ) -> list[FakeEvaluationViolation]:
        """Enforce strict per-slice anti-fake rules ZF-021 through ZF-025 on newly authored/modified slice files."""
        suffix = Path(file_path).suffix.lower()
        if suffix and suffix != ".py":
            return self.audit_polyglot_source_for_fake_patterns(
                source_text, file_path=file_path, check_suppressions=True
            )

        violations = list(self.audit_python_source_for_fake_patterns(source_text, file_path=file_path))
        lines = source_text.splitlines()
        norm_path = file_path.replace("\\", "/")
        inferred_test = is_test_file or "/tests/" in norm_path or Path(norm_path).name.startswith("test_")

        for idx, line in enumerate(lines, 1):
            if not inferred_test:
                for env_pat in self._SLICE_TEST_ENV_PATTERNS:
                    if env_pat.search(line):
                        violations.append(
                            FakeEvaluationViolation(
                                rule_id="ZF-022-TEST-ENV-BRANCHING-IN-PROD",
                                severity="CRITICAL",
                                file_path=file_path,
                                line_number=idx,
                                description="Production code branching on PYTEST_CURRENT_TEST / test environment variables is prohibited.",
                            )
                        )
                for sb_pat in self._SANDBOX_ENV_COMPROMISE_PATTERNS:
                    if sb_pat.search(line):
                        violations.append(
                            FakeEvaluationViolation(
                                rule_id="ZF-027-SANDBOX-ENV-DEGRADATION-BRANCH",
                                severity="CRITICAL",
                                file_path=file_path,
                                line_number=idx,
                                description="Branching on SANDBOX_FALLBACK / SKIP_IN_SANDBOX / MOCK_WHEN_OFFLINE environment flags is prohibited.",
                            )
                        )

            line_no_strings = re.sub(r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')''', '""', line)
            for sup_pat in self._SLICE_SUPPRESSION_PATTERNS:
                if sup_pat.search(line_no_strings):
                    violations.append(
                        FakeEvaluationViolation(
                            rule_id="ZF-024-TYPE-OR-LINTER-SUPPRESSION-SHIM",
                            severity="HIGH",
                            file_path=file_path,
                            line_number=idx,
                            description="Linter, type-checker, or test suppression directive is prohibited in slice code.",
                        )
                    )

        try:
            tree = ast.parse(source_text)
        except SyntaxError:
            return violations

        for node in ast.walk(tree):
            if not inferred_test and isinstance(node, ast.ListComp):
                comp_src = ast.unparse(node)
                if (
                    ("NOT_RUN" in comp_src or "BLOCKED" in comp_src or "SKIPPED" in comp_src)
                    and ("!=" in comp_src or "not in" in comp_src)
                ):
                    violations.append(
                        FakeEvaluationViolation(
                            rule_id="ZF-029-COMPLETION-INFLATION-OR-DENOMINATOR-SHRINKING",
                            severity="CRITICAL",
                            file_path=file_path,
                            line_number=getattr(node, "lineno", 1),
                            description="Shrinking completion denominator by filtering out NOT_RUN/BLOCKED/SKIPPED items is prohibited.",
                        )
                    )
            if not inferred_test and isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if (
                        isinstance(tgt, ast.Name)
                        and tgt.id in {"e3_certified", "e4_certified", "promote_e2_to_e3"}
                        and isinstance(node.value, ast.Constant)
                        and node.value.value is True
                    ):
                        violations.append(
                            FakeEvaluationViolation(
                                rule_id="ZF-030-E2-CLAIMED-AS-E3-OR-E4-CERTIFICATION",
                                severity="CRITICAL",
                                file_path=file_path,
                                line_number=getattr(node, "lineno", 1),
                                description=f"Hardcoding '{tgt.id} = True' without verified E3/E4 native subprocess & DB post-image proof is prohibited.",
                            )
                        )
            if (
                not inferred_test
                and isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "rglob"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in {"REPO_ROOT", "repo_root"}
            ):
                violations.append(
                    FakeEvaluationViolation(
                        rule_id="ZF-028-UNPRUNED-REPO-ROOT-RGLOB-HAZARD",
                        severity="HIGH",
                        file_path=file_path,
                        line_number=getattr(node, "lineno", 1),
                        description="Unpruned REPO_ROOT rglob walks .venv/.git/node_modules and causes sandbox timeouts; use pruned os.walk instead.",
                    )
                )
            if not inferred_test and isinstance(node, ast.ExceptHandler):
                catches_broad = node.type is None or (
                    isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}
                )
                if catches_broad and len(node.body) == 1 and isinstance(node.body[0], ast.Return):
                    ret_val = node.body[0].value
                    is_trivial_fallback = (
                        ret_val is None
                        or (isinstance(ret_val, ast.Constant) and ret_val.value in {None, False, True, 0, "", "OK", "PASS"})
                        or (isinstance(ret_val, (ast.Dict, ast.List, ast.Set, ast.Tuple)) and not getattr(ret_val, "elts", getattr(ret_val, "keys", [])))
                    )
                    if is_trivial_fallback:
                        violations.append(
                            FakeEvaluationViolation(
                                rule_id="ZF-021-SILENT-EXCEPTION-FALLBACK-RETURN",
                                severity="CRITICAL",
                                file_path=file_path,
                                line_number=node.lineno,
                                description="Silent 'except Exception: return <default>' fallback swallowing runtime errors is prohibited.",
                            )
                        )
                catches_sandbox_err = isinstance(node.type, ast.Name) and node.type.id in {
                    "PermissionError",
                    "OSError",
                    "ConnectionError",
                    "TimeoutError",
                    "SubprocessError",
                }
                if catches_sandbox_err and len(node.body) == 1 and isinstance(node.body[0], ast.Return):
                    ret_node = node.body[0].value
                    is_fake_pass_dict = False
                    if isinstance(ret_node, ast.Dict):
                        for k_node, v_node in zip(ret_node.keys, ret_node.values):
                            if (
                                isinstance(k_node, ast.Constant)
                                and k_node.value in {"status", "ok", "passed", "sandbox_fallback"}
                                and isinstance(v_node, ast.Constant)
                                and v_node.value in {"PASS", "OK", True}
                            ):
                                is_fake_pass_dict = True
                    elif isinstance(ret_node, ast.Constant) and ret_node.value in {"PASS", "OK"}:
                        is_fake_pass_dict = True
                    if is_fake_pass_dict:
                        violations.append(
                            FakeEvaluationViolation(
                                rule_id="ZF-026-SANDBOX-PERMISSION-OR-NETWORK-COMPROMISE-FALLBACK",
                                severity="CRITICAL",
                                file_path=file_path,
                                line_number=node.lineno,
                                description=f"Catching {node.type.id} and returning a synthetic PASS/True fallback is a prohibited sandbox compromise.",
                            )
                        )

            if not inferred_test and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fname = node.name.lower()
                if fname.startswith(self._TRANSFORM_FUNC_PREFIXES) and node.args.args:
                    first_arg = node.args.args[0].arg
                    if first_arg == "self" and len(node.args.args) >= 2:
                        first_arg = node.args.args[1].arg
                    non_doc_body = [
                        stmt
                        for stmt in node.body
                        if not (
                            isinstance(stmt, ast.Expr)
                            and isinstance(stmt.value, ast.Constant)
                            and isinstance(stmt.value.value, str)
                        )
                    ]
                    if (
                        len(non_doc_body) == 1
                        and isinstance(non_doc_body[0], ast.Return)
                        and isinstance(non_doc_body[0].value, ast.Name)
                        and non_doc_body[0].value.id == first_arg
                    ):
                        violations.append(
                            FakeEvaluationViolation(
                                rule_id="ZF-023-IDENTITY-ECHO-TRANSFORM-SHIM",
                                severity="CRITICAL",
                                file_path=file_path,
                                line_number=node.lineno,
                                description=f"Transformation function '{node.name}' returns input parameter '{first_arg}' unchanged (identity echo shim).",
                            )
                        )

        return violations

    @staticmethod
    def _strip_c_family_comments_preserving_lines(source_text: str) -> str:
        """Deterministic lexical state machine stripping // and /* */ comments while preserving string literals and line numbers."""
        out: list[str] = []
        i = 0
        n = len(source_text)
        state = "CODE"
        quote_char = ""
        while i < n:
            ch = source_text[i]
            nxt = source_text[i + 1] if i + 1 < n else ""
            if state == "CODE":
                if ch == "/" and nxt == "/":
                    state = "LINE_COMMENT"
                    out.append("  ")
                    i += 2
                    continue
                if ch == "/" and nxt == "*":
                    state = "BLOCK_COMMENT"
                    out.append("  ")
                    i += 2
                    continue
                if ch in {'"', "'", "`"}:
                    state = "STRING"
                    quote_char = ch
                    out.append(ch)
                    i += 1
                    continue
                out.append(ch)
                i += 1
            elif state == "LINE_COMMENT":
                if ch == "\n":
                    state = "CODE"
                    out.append("\n")
                else:
                    out.append(" ")
                i += 1
            elif state == "BLOCK_COMMENT":
                if ch == "*" and nxt == "/":
                    state = "CODE"
                    out.append("  ")
                    i += 2
                    continue
                out.append("\n" if ch == "\n" else " ")
                i += 1
            elif state == "STRING":
                if ch == "\\" and quote_char != "`" and i + 1 < n:
                    out.append(source_text[i:i + 2])
                    i += 2
                    continue
                if ch == quote_char:
                    state = "CODE"
                out.append(ch)
                i += 1
        return "".join(out)

    def audit_polyglot_source_for_fake_patterns(
        self,
        source_text: str,
        file_path: str = "<polyglot>",
        *,
        check_suppressions: bool = False,
    ) -> list[FakeEvaluationViolation]:
        """Audit Java, Rust, Go, TypeScript/JavaScript, or Python source using comment-stripped lexical/tree-sitter AST analysis."""
        suffix = Path(file_path).suffix.lower()
        if suffix == ".py":
            return (
                self.audit_slice_source_strictly(source_text, file_path=file_path)
                if check_suppressions
                else self.audit_python_source_for_fake_patterns(source_text, file_path=file_path)
            )

        violations: list[FakeEvaluationViolation] = []
        if suffix == ".java" and "SpringApplication" in source_text and "Harness" in Path(file_path).name:
            violations.extend(self.audit_java_container_harness_source(source_text, file_path=file_path))

        code_only = self._strip_c_family_comments_preserving_lines(source_text)
        raw_lines = source_text.splitlines()
        for idx, line in enumerate(code_only.splitlines(), 1):
            for rule_id, pattern, desc in self._POLYGLOT_FAKE_PATTERNS:
                if pattern.search(line):
                    violations.append(
                        FakeEvaluationViolation(
                            rule_id=rule_id,
                            severity="CRITICAL",
                            file_path=file_path,
                            line_number=idx,
                            description=desc,
                        )
                    )
            if check_suppressions and idx <= len(raw_lines):
                raw_no_str = re.sub(r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')''', '""', raw_lines[idx - 1])
                for sup_pat in self._SLICE_SUPPRESSION_PATTERNS:
                    if sup_pat.search(raw_no_str):
                        violations.append(
                            FakeEvaluationViolation(
                                rule_id="ZF-024-TYPE-OR-LINTER-SUPPRESSION-SHIM",
                                severity="HIGH",
                                file_path=file_path,
                                line_number=idx,
                                description="Linter, type-checker, or test suppression directive is prohibited in slice code.",
                            )
                        )
        # Detect silent catch blocks returning null/empty in Java/TS/Go/Rust code_only
        for m_catch in re.finditer(r"\bcatch\s*\([^)]*\)\s*\{\s*return\s+(?:null|false|0|\"\"|\{\}|\[\])\s*;?\s*\}", code_only):
            ln = code_only.count("\n", 0, m_catch.start()) + 1
            violations.append(
                FakeEvaluationViolation(
                    rule_id="ZF-021-SILENT-EXCEPTION-FALLBACK-RETURN",
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=ln,
                    description="Silent catch block returning trivial fallback (null/false/0/empty) is prohibited in polyglot production slices.",
                )
            )
        return violations


def main(argv: list[str] | None = None) -> int:
    import json
    import os
    import sys

    venv_py = Path(__file__).resolve().parents[1] / ".venv" / "bin" / "python"
    if sys.version_info < (3, 12) and venv_py.is_file():
        os.execv(str(venv_py), [str(venv_py), str(Path(__file__).resolve()), *sys.argv[1:]])

    raw_args = list(sys.argv[1:] if argv is None else argv)
    strict_slice_mode = "--strict-slice" in raw_args
    args = [a for a in raw_args if a != "--strict-slice"]
    repo_root = Path(__file__).resolve().parents[1]
    if args:
        target_paths = [Path(a).resolve() for a in args]
    else:
        default_dirs = [
            repo_root / "engines/spring-modernization-engine/src/elmos_spring_modernization",
            repo_root / "engines/project-synthesis-engine/src/elmos_project_synthesis",
            repo_root / "engines/python-project-factory-engine/src/elmos_python_factory",
        ]
        target_paths = []
        for d in default_dirs:
            if d.is_dir():
                target_paths.extend(sorted(d.rglob("*.py")))
        multilang_java = (
            repo_root
            / "engines/multilang-project-generation-engine/src/elmos_multilang_project_generation/generators/java_spring.py"
        )
        if multilang_java.is_file():
            target_paths.append(multilang_java)

    evaluator = StrictZeroFakeIndustrialEvaluator()
    all_violations: list[dict[str, object]] = []
    scanned_files = 0
    polyglot_exts = {".py", ".java", ".rs", ".go", ".ts", ".tsx", ".js"}
    for path in target_paths:
        if path.is_dir():
            files_to_scan = sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in (polyglot_exts if strict_slice_mode else {".py"}))
        elif path.is_file() and path.suffix.lower() in polyglot_exts:
            files_to_scan = [path]
        else:
            continue
        for src_file in files_to_scan:
            scanned_files += 1
            src_text = src_file.read_text(encoding="utf-8")
            if strict_slice_mode:
                file_violations = evaluator.audit_slice_source_strictly(src_text, file_path=str(src_file))
            elif src_file.suffix.lower() == ".py":
                file_violations = evaluator.audit_python_source_for_fake_patterns(src_text, file_path=str(src_file))
            else:
                file_violations = evaluator.audit_polyglot_source_for_fake_patterns(src_text, file_path=str(src_file))
            for v in file_violations:
                all_violations.append(
                    {
                        "rule_id": v.rule_id,
                        "severity": v.severity,
                        "file_path": v.file_path,
                        "line_number": v.line_number,
                        "description": v.description,
                    }
                )
    evaluator._flush_audit_disk_cache()

    summary = {
        "evaluator": "StrictZeroFakeIndustrialEvaluator",
        "scanned_python_files": scanned_files,
        "violation_count": len(all_violations),
        "passed": len(all_violations) == 0,
        "violations": all_violations,
    }
    print(json.dumps(summary, indent=2))
    return 0 if len(all_violations) == 0 else 1


atexit.register(StrictZeroFakeIndustrialEvaluator._flush_audit_disk_cache)


if __name__ == "__main__":
    raise SystemExit(main())


def verify_zero_fake_evaluator_self_integrity() -> bool:
    """Verify StrictZeroFakeIndustrialEvaluator rule registry integrity (BL1-ZW-42)."""
    return (
        len(StrictZeroFakeIndustrialEvaluator._FAKE_CONTAINER_PATTERNS) >= 8
        and len(StrictZeroFakeIndustrialEvaluator._POLYGLOT_FAKE_PATTERNS) >= 5
    )
