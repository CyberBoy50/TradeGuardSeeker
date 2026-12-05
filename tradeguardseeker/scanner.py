"""Repository walking and per-file scanning.

The scanner never executes repo code. It reads files as text, applies
the line-level rules, collects per-file signals (key handling, network
sends, obfuscation), assembles the file-level rules (TG-006, TG-007,
TG-013), parses dependency manifests (TG-010 scripts, TG-018, TG-019),
and decodes base64/hex blobs to rescan hidden text for webhook/URL
patterns (evidence always cites the blob's own line).
"""

from __future__ import annotations

import json
import os
import re

from . import rules as R
from .models import Finding, RepoReport, ScanStats
from .scoring import compute_verdict

SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", ".tox",
    "dist", "build", ".next", "target", ".idea", ".vscode", ".mypy_cache",
    ".pytest_cache", "vendor", "bower_components",
}

TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".json",
    ".sh", ".bash", ".zsh", ".bat", ".ps1", ".md", ".markdown", ".txt",
    ".toml", ".yml", ".yaml", ".cfg", ".ini", ".env.example", ".sol",
}

BINARY_HIGH_EXTENSIONS = {".exe", ".dll", ".scr", ".msi", ".com"}
BINARY_MEDIUM_EXTENSIONS = {".so", ".dylib", ".bin", ".elf", ".o", ".a", ".dat"}

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_BLOBS_PER_FILE = 25

_CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".sol"}
_DOC_EXTENSIONS = {".md", ".markdown", ".txt"}


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def _finding(rule_id: str, severity: str, file: str, line: int,
             evidence: str, snippet: str = "") -> Finding:
    rule = R.RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule_id,
        rule_name=rule.name,
        category=rule.category,
        severity=severity,
        file=file,
        line=line,
        evidence=evidence,
        snippet=R.mask_evidence(snippet) if snippet else "",
    )


class _FileSignals:
    """Per-file signal collection used to assemble file-level rules."""

    def __init__(self) -> None:
        self.key_lines: list[int] = []        # TG-001/TG-002 lines
        self.exfil_lines: list[int] = []      # TG-004/TG-005 lines
        self.send_lines: list[int] = []       # any network-send call
        self.obfuscation_lines: list[int] = []  # TG-007/TG-009 lines
        self.decode_lines: list[int] = []
        self.exec_lines: list[int] = []
        self.transfer_from_lines: list[int] = []
        self.balance_of_lines: list[int] = []
        self.sweep_name_lines: list[int] = []
        self.transfer_lines: list[int] = []


def _scan_post_calls(lines: list[str], relpath: str, signals: _FileSignals,
                     findings: list[Finding], enabled: set[str] | None) -> None:
    """TG-005: POST-ish calls to literal non-allowlisted hosts."""
    # Simple `name = "https://..."` resolution within the file.
    url_vars: dict[str, str] = {}
    assign_re = re.compile(r"""(\w+)\s*[:=]\s*["'](https?://[^"']+)["']""")
    for line in lines:
        m = assign_re.search(line)
        if m:
            url_vars[m.group(1)] = m.group(2)

    for idx, line in enumerate(lines, start=1):
        if R.SEND_CALL_RE.search(line):
            signals.send_lines.append(idx)
        if not R.POST_CALL_RE.search(line):
            continue
        urls = R.extract_urls(line)
        if not urls:
            # fetch(url_var, ...) style — resolve simple variables.
            var_m = re.search(r"\(\s*(\w+)\s*[,)]", line)
            if var_m and var_m.group(1) in url_vars:
                urls = [url_vars[var_m.group(1)]]
        for url in urls:
            host = R.host_of(url)
            if not host or R.is_allowlisted_host(host) or R.is_example_host(host):
                continue
            if R.find_webhook_hits(url):
                continue  # TG-004 covers webhook-shaped URLs
            signals.exfil_lines.append(idx)
            if enabled is None or "TG-005" in enabled:
                findings.append(_finding(
                    "TG-005", "high", relpath, idx,
                    f"Network POST to non-exchange host {host} — trading bots should only talk to exchange/RPC APIs; verify what data leaves in this call",
                    line,
                ))


def _scan_decoded_blobs(lines: list[str], relpath: str, signals: _FileSignals,
                        findings: list[Finding], enabled: set[str] | None) -> None:
    """Rescan base64/hex blob contents for hidden webhook/URL patterns."""
    blob_count = 0
    for idx, line in enumerate(lines, start=1):
        for blob_re in (R.B64_BLOB_RE, R.HEX_BLOB_RE):
            for m in blob_re.finditer(line):
                if blob_count >= MAX_BLOBS_PER_FILE:
                    return
                blob_count += 1
                decoded = R.decode_blob(m.group(1))
                if not decoded:
                    continue
                for sev, desc, _matched in R.find_webhook_hits(decoded):
                    signals.exfil_lines.append(idx)
                    if enabled is None or "TG-004" in enabled:
                        findings.append(_finding(
                            "TG-004", sev, relpath, idx,
                            f"{desc} hidden inside an encoded blob (decoded preview: {R.mask_evidence(decoded, 80)})",
                            line,
                        ))
                for url in R.extract_urls(decoded):
                    host = R.host_of(url)
                    if (host and not R.is_allowlisted_host(host)
                            and not R.is_example_host(host)
                            and not R.find_webhook_hits(url)):
                        signals.exfil_lines.append(idx)
                        if enabled is None or "TG-005" in enabled:
                            findings.append(_finding(
                                "TG-005", "high", relpath, idx,
                                f"Encoded blob decodes to a URL on non-exchange host {host} (decoded preview: {R.mask_evidence(decoded, 80)})",
                                line,
                            ))


def _scan_code_lines(lines: list[str], relpath: str, signals: _FileSignals,
                     findings: list[Finding], enabled: set[str] | None) -> None:
    def on(rule_id: str) -> bool:
        return enabled is None or rule_id in enabled

    for idx, line in enumerate(lines, start=1):
        # TG-001 key handling
        if R.KEY_HANDLING_RE.search(line) or R.KEY_HANDLING_EXTRA_RE.search(line):
            signals.key_lines.append(idx)
            if on("TG-001"):
                findings.append(_finding(
                    "TG-001", "medium", relpath, idx,
                    "Code handles private keys / seed phrases / keystores or signs raw transactions — legitimate for self-custody bots, dangerous if this data can leave the machine",
                    line,
                ))
        # TG-002 hardcoded key material
        for sev, evidence, _matched in R.find_hardcoded_key_hits(line):
            signals.key_lines.append(idx)
            if on("TG-002"):
                findings.append(_finding("TG-002", sev, relpath, idx, evidence, line))
        # TG-003 asks user for keys
        if not R._NEGATION_RE.search(line):
            if R.ASK_KEY_STRONG_RE.search(line) or R.KEY_PROMPT_RE.search(line):
                signals.key_lines.append(idx)
                if on("TG-003"):
                    findings.append(_finding(
                        "TG-003", "critical", relpath, idx,
                        "Asks the user to paste/enter/submit a private key or seed phrase (or prompts for it) — no legitimate bot needs your seed phrase pasted anywhere",
                        line,
                    ))
            elif R.ASK_KEY_WEAK_RE.search(line):
                signals.key_lines.append(idx)
                if on("TG-003"):
                    findings.append(_finding(
                        "TG-003", "medium", relpath, idx,
                        "Tells the user to place a private key/seed phrase in config — normal for self-custody bots only if the key never leaves the local machine; verify where it is read and sent",
                        line,
                    ))
        # TG-004 webhooks (line level)
        for sev, desc, _matched in R.find_webhook_hits(line):
            signals.exfil_lines.append(idx)
            if on("TG-004"):
                findings.append(_finding(
                    "TG-004", sev, relpath, idx,
                    f"{desc} hardcoded — webhooks are also used for legitimate trade alerts, so check exactly what data is sent to it",
                    line,
                ))
        # TG-008 dynamic exec (suppressed later if TG-007 fires for the file)
        if R.EXEC_NONLITERAL_RE.search(line):
            signals.exec_lines.append(idx)
            if on("TG-008"):
                findings.append(_finding(
                    "TG-008", "high", relpath, idx,
                    "Dynamic code execution (eval/exec/Function/pickle/marshal) on a non-literal value — executed code is not visible to a reader",
                    line,
                ))
        elif R.EXEC_SINK_RE.search(line):
            signals.exec_lines.append(idx)
        if R.DECODE_RE.search(line):
            signals.decode_lines.append(idx)
        # TG-009 obfuscation
        obf_evidence = None
        if R.B64_BLOB_RE.search(line):
            obf_evidence = "Long base64 blob in source — readable text is hidden from review"
        elif R.HEX_BLOB_RE.search(line):
            obf_evidence = "Long hex blob in source — readable text is hidden from review"
        elif R.CHR_CHAIN_RE.search(line):
            obf_evidence = "String built character-by-character (chr()/fromCharCode) — hides readable text"
        elif R.CONCAT_URL_RE.search(line):
            obf_evidence = "URL built by string concatenation — hides the real destination from review"
        elif R.REVERSED_LITERAL_RE.search(line):
            obf_evidence = "Reversed string literal — hides readable text"
        elif R.HEX_ESCAPE_RUN_RE.search(line):
            obf_evidence = "Long \\x escape run — hides readable text"
        if obf_evidence:
            signals.obfuscation_lines.append(idx)
            if on("TG-009"):
                findings.append(_finding("TG-009", "medium", relpath, idx, obf_evidence, line))
        # TG-011 pipe-to-shell
        if R.PIPE_TO_SHELL_RE.search(line):
            if on("TG-011"):
                findings.append(_finding(
                    "TG-011", "high", relpath, idx,
                    "Download-and-run shell pattern (pipe-to-shell or encoded PowerShell) — executes remote code sight-unseen",
                    line,
                ))
        # TG-012 unlimited approval
        if R.UNLIMITED_APPROVE_RE.search(line):
            if on("TG-012"):
                findings.append(_finding(
                    "TG-012", "critical", relpath, idx,
                    "Unlimited token approval (MaxUint256-scale allowance or setApprovalForAll(true)) — the spender can move the full token balance at any time",
                    line,
                ))
        # TG-014 sign typed data
        if R.SIGN_TYPED_DATA_RE.search(line):
            if on("TG-014"):
                findings.append(_finding(
                    "TG-014", "high", relpath, idx,
                    "Typed-data / raw signature flow (signTypedData, personal_sign, eth_sign, Permit2, Seaport) — the signature surface wallet drainers abuse; legitimate dApps use these for gasless approvals, so check what is being signed",
                    line,
                ))
        # TG-013 signal collection
        if R.TRANSFER_FROM_RE.search(line):
            signals.transfer_from_lines.append(idx)
            signals.transfer_lines.append(idx)
        if R.BALANCE_OF_RE.search(line):
            signals.balance_of_lines.append(idx)
        if R.SWEEP_NAME_RE.search(line):
            signals.sweep_name_lines.append(idx)
        if re.search(r"\.transfer\s*\(", line):
            signals.transfer_lines.append(idx)


def _scan_doc_lines(lines: list[str], relpath: str, signals: _FileSignals,
                    findings: list[Finding], enabled: set[str] | None) -> None:
    def on(rule_id: str) -> bool:
        return enabled is None or rule_id in enabled

    for idx, line in enumerate(lines, start=1):
        if not R._NEGATION_RE.search(line):
            if R.ASK_KEY_STRONG_RE.search(line):
                signals.key_lines.append(idx)
                if on("TG-003"):
                    findings.append(_finding(
                        "TG-003", "critical", relpath, idx,
                        "Documentation tells the user to paste/enter/submit a private key or seed phrase — no legitimate bot needs your seed phrase pasted anywhere",
                        line,
                    ))
            elif R.ASK_KEY_WEAK_RE.search(line):
                signals.key_lines.append(idx)
                if on("TG-003"):
                    findings.append(_finding(
                        "TG-003", "medium", relpath, idx,
                        "Documentation tells the user to place a private key/seed phrase in config — normal for self-custody bots only if the key never leaves the local machine",
                        line,
                    ))
        if R.HYPE_RE.search(line):
            if on("TG-016"):
                findings.append(_finding(
                    "TG-016", "medium", relpath, idx,
                    "Profit-hype marketing (guaranteed/extreme returns) — honest trading software does not promise profits; hype is the lure half of the drainer pattern",
                    line,
                ))
        for sev, desc, _matched in R.find_webhook_hits(line):
            signals.exfil_lines.append(idx)
            if on("TG-004"):
                findings.append(_finding(
                    "TG-004", sev, relpath, idx,
                    f"{desc} in documentation — a live webhook URL in docs is a leaked credential and an exfiltration channel",
                    line,
                ))


def _assemble_file_level_rules(relpath: str, signals: _FileSignals,
                               findings: list[Finding],
                               enabled: set[str] | None) -> None:
    def on(rule_id: str) -> bool:
        return enabled is None or rule_id in enabled

    # TG-007 decode-then-execute (file level). Suppresses TG-008 here.
    if signals.decode_lines and signals.exec_lines:
        if on("TG-007"):
            findings.append(_finding(
                "TG-007", "critical", relpath, signals.exec_lines[0],
                f"Decode-then-execute: decoding at line {signals.decode_lines[0]} and dynamic execution at line {signals.exec_lines[0]} in the same file — the executed payload is hidden from plain reading",
                "",
            ))
        findings[:] = [f for f in findings
                       if not (f.rule_id == "TG-008" and f.file == relpath)]

    # TG-006 keys + exfiltration (file level).
    has_exfil = bool(signals.exfil_lines) or (
        bool(signals.send_lines) and bool(signals.obfuscation_lines)
    )
    if signals.key_lines and has_exfil and on("TG-006"):
        exfil_line = signals.exfil_lines[0] if signals.exfil_lines else signals.send_lines[0]
        findings.append(_finding(
            "TG-006", "critical", relpath, signals.key_lines[0],
            f"Key material handled at line {signals.key_lines[0]} and an outbound channel at line {exfil_line} in the same file — keys can leave the machine through this code path",
            "",
        ))

    # TG-013 sweep patterns (file level).
    if signals.transfer_from_lines and signals.balance_of_lines and on("TG-013"):
        findings.append(_finding(
            "TG-013", "high", relpath, signals.transfer_from_lines[0],
            f"transferFrom (line {signals.transfer_from_lines[0]}) combined with balanceOf (line {signals.balance_of_lines[0]}) — the full-balance sweep shape used to empty wallets",
            "",
        ))
    elif signals.sweep_name_lines and signals.transfer_lines and on("TG-013"):
        findings.append(_finding(
            "TG-013", "high", relpath, signals.sweep_name_lines[0],
            f"Sweep/drain-named function at line {signals.sweep_name_lines[0]} with token transfers in the same file — check whose balances it moves and where",
            "",
        ))


def _scan_requirements(text: str, relpath: str, findings: list[Finding],
                       enabled: set[str] | None) -> None:
    def on(rule_id: str) -> bool:
        return enabled is None or rule_id in enabled

    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = R.EXTRA_INDEX_RE.search(line)
        if m:
            host = R.host_of(m.group(1))
            if host and host not in ("pypi.org", "files.pythonhosted.org"):
                if on("TG-018"):
                    findings.append(_finding(
                        "TG-018", "medium", relpath, idx,
                        f"Packages resolved from non-PyPI index host {host} — a compromised or typosquatted index serves malicious packages under trusted names",
                        raw,
                    ))
            continue
        if R.GIT_DEP_RE.search(line) or R.DIRECT_URL_DEP_RE.search(line):
            if on("TG-018"):
                findings.append(_finding(
                    "TG-018", "medium", relpath, idx,
                    "Dependency installed from a git/direct URL instead of a pinned registry release — the code fetched can change without a version bump",
                    raw,
                ))
            continue
        name = re.split(r"[<>=!~\[\s;]", line, maxsplit=1)[0].strip()
        if name and not name.startswith("-"):
            hit = R.typosquat_check(name)
            if hit and on("TG-019"):
                popular, dist = hit
                findings.append(_finding(
                    "TG-019", "high", relpath, idx,
                    f"Dependency '{name}' is {dist} edit(s) from popular package '{popular}' — typosquat-shaped names are a standard malicious-package vector; verify the exact name on PyPI",
                    raw,
                ))


def _scan_package_json(text: str, relpath: str, findings: list[Finding],
                       enabled: set[str] | None) -> None:
    def on(rule_id: str) -> bool:
        return enabled is None or rule_id in enabled

    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return
    if not isinstance(data, dict):
        return
    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for script_name in ("preinstall", "install", "postinstall", "prepare"):
            cmd = scripts.get(script_name)
            if isinstance(cmd, str) and R.INSTALL_SCRIPT_RISK_RE.search(cmd):
                if on("TG-010"):
                    findings.append(_finding(
                        "TG-010", "critical", relpath, 1,
                        f"package.json '{script_name}' script runs shell/network commands at install time: {R.mask_evidence(cmd, 100)}",
                        "",
                    ))
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if isinstance(spec, str) and R.GIT_DEP_RE.search(spec):
                if on("TG-018"):
                    findings.append(_finding(
                        "TG-018", "medium", relpath, 1,
                        f"Dependency '{name}' installed from '{R.mask_evidence(spec, 80)}' instead of a pinned registry release",
                        "",
                    ))
                continue
            hit = R.typosquat_check(name)
            if hit and on("TG-019"):
                popular, dist = hit
                findings.append(_finding(
                    "TG-019", "high", relpath, 1,
                    f"Dependency '{name}' is {dist} edit(s) from popular package '{popular}' — typosquat-shaped names are a standard malicious-package vector; verify the exact name on npm",
                    "",
                ))


def _scan_pyproject(text: str, relpath: str, findings: list[Finding],
                    enabled: set[str] | None) -> None:
    def on(rule_id: str) -> bool:
        return enabled is None or rule_id in enabled

    if R.GIT_DEP_RE.search(text) and on("TG-018"):
        for idx, line in enumerate(text.splitlines(), start=1):
            if R.GIT_DEP_RE.search(line):
                findings.append(_finding(
                    "TG-018", "medium", relpath, idx,
                    "Dependency installed from a git/direct URL instead of a pinned registry release",
                    line,
                ))
                break
    seen: set[str] = set()
    for m in re.finditer(r"""["']([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:[><=~!]=?|@|;)""", text):
        name = m.group(1)
        if name in seen:
            continue
        seen.add(name)
        hit = R.typosquat_check(name)
        if hit and on("TG-019"):
            popular, dist = hit
            line_no = text[: m.start()].count("\n") + 1
            findings.append(_finding(
                "TG-019", "high", relpath, line_no,
                f"Dependency '{name}' is {dist} edit(s) from popular package '{popular}' — typosquat-shaped names are a standard malicious-package vector; verify the exact name on PyPI",
                "",
            ))


def _scan_setup_py(lines: list[str], relpath: str, findings: list[Finding],
                   enabled: set[str] | None) -> None:
    if enabled is not None and "TG-010" not in enabled:
        return
    for idx, line in enumerate(lines, start=1):
        if R.SETUP_PY_RISK_RE.search(line):
            findings.append(_finding(
                "TG-010", "critical", relpath, idx,
                "setup.py performs network/subprocess/dynamic execution at install time — installing this package runs arbitrary code before you can review the bot",
                line,
            ))
            return


def _check_minified(text: str, relpath: str, findings: list[Finding],
                    enabled: set[str] | None) -> None:
    if enabled is not None and "TG-017" not in enabled:
        return
    lines = text.splitlines()
    if not lines:
        return
    max_len = max(len(l) for l in lines)
    avg_len = sum(len(l) for l in lines) / len(lines)
    is_min_name = relpath.lower().endswith(".min.js")
    if is_min_name or max_len > 2000 or (avg_len > 400 and len(text) > 5000):
        findings.append(_finding(
            "TG-017", "medium", relpath, 1,
            f"Minified/bulk-obfuscated JavaScript (longest line {max_len:,} chars, average {avg_len:.0f}) — committed as bot logic, this cannot be realistically audited by a human",
            "",
        ))


def scan_text_file(relpath: str, text: str, enabled: set[str] | None = None) -> list[Finding]:
    """Scan one text file's content. Exposed for tests."""
    findings: list[Finding] = []
    signals = _FileSignals()
    lines = text.splitlines()
    ext = os.path.splitext(relpath)[1].lower()
    base = os.path.basename(relpath).lower()

    if ext in _DOC_EXTENSIONS or base.startswith("readme"):
        _scan_doc_lines(lines, relpath, signals, findings, enabled)
    elif ext in _CODE_EXTENSIONS or ext in {".sh", ".bash", ".zsh", ".bat", ".ps1", ".yml", ".yaml", ".json", ".toml", ".cfg", ".ini"}:
        _scan_code_lines(lines, relpath, signals, findings, enabled)
        _scan_post_calls(lines, relpath, signals, findings, enabled)
        _scan_decoded_blobs(lines, relpath, signals, findings, enabled)
        _assemble_file_level_rules(relpath, signals, findings, enabled)
    else:
        _scan_code_lines(lines, relpath, signals, findings, enabled)
        _assemble_file_level_rules(relpath, signals, findings, enabled)

    if base == "setup.py":
        _scan_setup_py(lines, relpath, findings, enabled)
    if base == "package.json":
        _scan_package_json(text, relpath, findings, enabled)
    if base.startswith("requirements") and ext == ".txt":
        _scan_requirements(text, relpath, findings, enabled)
    if base == "pyproject.toml":
        _scan_pyproject(text, relpath, findings, enabled)
    if ext in {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}:
        _check_minified(text, relpath, findings, enabled)
    return findings


def _walk_repo(root: str):
    """Yield (relpath, abspath) for every file, skipping vendor/VCS dirs."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        dirnames.sort()
        for name in sorted(filenames):
            abspath = os.path.join(dirpath, name)
            relpath = os.path.relpath(abspath, root)
            yield relpath, abspath


def scan_repo(path: str, enabled: set[str] | None = None) -> RepoReport:
    """Scan a repository directory (or a single file) and build the report."""
    report = RepoReport(repo=path)
    stats = report.stats
    findings: list[Finding] = []

    def on(rule_id: str) -> bool:
        return enabled is None or rule_id in enabled

    if os.path.isfile(path):
        files = [(os.path.basename(path), path)]
        root = os.path.dirname(os.path.abspath(path))
    else:
        files = list(_walk_repo(path))
        root = path

    for relpath, abspath in files:
        ext = os.path.splitext(relpath)[1].lower()
        if os.path.islink(abspath):
            stats.files_skipped_other += 1
            continue
        try:
            size = os.path.getsize(abspath)
            with open(abspath, "rb") as fh:
                data = fh.read(MAX_FILE_BYTES + 1)
        except OSError:
            stats.files_skipped_other += 1
            continue

        binary = _is_binary(data)
        if ext in BINARY_HIGH_EXTENSIONS or ext in BINARY_MEDIUM_EXTENSIONS or binary:
            if ext in BINARY_HIGH_EXTENSIONS:
                sev, desc = "high", "Executable binary committed to the repo"
            elif ext in BINARY_MEDIUM_EXTENSIONS:
                sev, desc = "medium", "Binary blob committed to the repo"
            elif ext in TEXT_EXTENSIONS or ext in _CODE_EXTENSIONS:
                sev, desc = "medium", "Binary content in a file with a source/text extension (disguised binary)"
            else:
                sev, desc = "medium", "Binary file committed to the repo"
            if on("TG-015"):
                findings.append(_finding(
                    "TG-015", sev, relpath, 1,
                    f"{desc} ({size:,} bytes) — binaries cannot be audited by reading; a trading bot has no legitimate need to ship opaque executables",
                    "",
                ))
            stats.files_skipped_binary += 1
            continue

        if ext not in TEXT_EXTENSIONS and not os.path.basename(relpath).lower().startswith(("readme", "requirements", "license", "makefile")):
            stats.files_skipped_other += 1
            continue

        truncated = len(data) > MAX_FILE_BYTES
        if truncated:
            stats.truncated_files += 1
            data = data[:MAX_FILE_BYTES]
        text = data.decode("utf-8", errors="replace")
        stats.files_scanned += 1
        stats.lines_scanned += text.count("\n") + 1
        findings.extend(scan_text_file(relpath, text, enabled))

    # Sort worst-first for the report.
    findings.sort(key=lambda f: (-f.severity_rank, f.file, f.line, f.rule_id))
    report.findings = findings
    verdict, score, combos, category_points = compute_verdict(findings)
    report.verdict = verdict
    report.score = score
    report.combos = combos
    report.category_points = category_points
    return report
