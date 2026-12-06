"""Audit CI workflow files (GitHub Actions YAML) for common supply-chain and
secret-handling mistakes. Line-based heuristic scan, not a full YAML parser:
it reads the file as text and looks for known risky shapes. Offline; it never
runs the workflow. A clean result does not certify a workflow as safe."""
import json
import re
import sys
from fnmatch import fnmatch

BRANCH_REFS = ("master", "main", "dev", "develop", "release")
PIN_RE = re.compile(r"uses:\s*([\w./-]+)@(\S+)")
SECRET_ECHO_RE = re.compile(r"echo[^\n]*\$\{\{\s*secrets\.")
PIPE_SHELL_RE = re.compile(r"(curl|wget)[^\n]*\|\s*(sudo\s+)?(sh|bash)")
HEAD_CHECKOUT_RE = re.compile(r"(github\.head_ref|pull_request\.head)")


def scan_lines(lines):
    findings = []
    has_pr_target = any("pull_request_target" in l for l in lines)
    head_checkout_lines = [i for i, l in enumerate(lines) if HEAD_CHECKOUT_RE.search(l)]
    if has_pr_target and head_checkout_lines:
        findings.append({"severity": "high", "line": head_checkout_lines[0] + 1,
                         "issue": "pull_request_target checks out contributor code; secrets can leak"})
    elif has_pr_target:
        findings.append({"severity": "medium", "line": None,
                         "issue": "pull_request_target in use; confirm no contributor code runs"})
    for i, line in enumerate(lines, start=1):
        m = PIN_RE.search(line)
        if m:
            action, refname = m.groups()
            if not re.fullmatch(r"[0-9a-f]{40}", refname):
                sev = "medium" if refname in BRANCH_REFS else "low"
                findings.append({"severity": sev, "line": i,
                                 "issue": "action %s pinned to %s, not a commit SHA" % (action, refname)})
        if SECRET_ECHO_RE.search(line):
            findings.append({"severity": "high", "line": i,
                             "issue": "secret value echoed; it can land in logs"})
        if PIPE_SHELL_RE.search(line):
            findings.append({"severity": "high", "line": i,
                             "issue": "download piped straight to a shell"})
        if re.search(r"permissions:\s*write-all", line):
            findings.append({"severity": "medium", "line": i,
                             "issue": "permissions: write-all grants every scope"})
    if not any(re.match(r"^permissions:", l) for l in lines):
        findings.append({"severity": "low", "line": None,
                         "issue": "no top-level permissions block; token gets defaults"})
    return findings


def audit_file(path):
    with open(path, "r", encoding="utf-8") as fh:
        return scan_lines(fh.read().splitlines())


def main(argv):
    if len(argv) != 2:
        print("usage: python ci_workflow_audit.py <workflow.yml>", file=sys.stderr)
        return 2
    findings = audit_file(argv[1])
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: order.get(f["severity"], 4))
    print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
