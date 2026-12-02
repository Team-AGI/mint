"""Shared Trivy report parsing for intake and running images."""
import json
from datetime import datetime, timezone

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def database_time(document):
    try:
        value = datetime.fromisoformat(document["VulnerabilityDB"]["UpdatedAt"].replace("Z", "+00:00"))
        return value.astimezone(timezone.utc) if value.tzinfo else None
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def trivy_counts(report, root, limit=200, in_scope=None):
    """Severity counts, findings and the number outside `in_scope(target)`: those are kept, marked out_of_scope and not counted."""
    document = json.loads(report.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not document.get("SchemaVersion"):
        raise ValueError("Trivy 결과의 SchemaVersion이 없습니다.")
    counts = {level: 0 for level in SEVERITY_ORDER}
    findings = []
    prefix = str(root).rstrip("/") + "/"
    results = document.get("Results") or []
    if not isinstance(results, list):
        raise ValueError("Trivy Results 형식 오류")
    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Trivy 결과 항목 형식 오류")
        target = result.get("Target", "")
        if not isinstance(target, str):
            raise ValueError("Trivy 대상 형식 오류")
        target = target[len(prefix):] if target.startswith(prefix) else target
        scoped = in_scope is None or in_scope(target)
        for group in ("Vulnerabilities", "Misconfigurations", "Secrets"):
            items = result.get(group) or []
            if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                raise ValueError("Trivy 발견 항목 형식 오류")
            for item in items:
                severity = str(item.get("Severity", "UNKNOWN")).upper()
                if severity in counts and scoped:
                    counts[severity] += 1
                findings.append({
                    "severity": severity,
                    "id": item.get("VulnerabilityID") or item.get("ID") or item.get("RuleID") or group,
                    "title": item.get("Title") or item.get("Message") or group,
                    "target": target,
                    "package": item.get("PkgName"), "installed_version": item.get("InstalledVersion"),
                    "fixed_version": item.get("FixedVersion"), "reference": item.get("PrimaryURL"),
                    **({} if scoped else {"out_of_scope": True}),
                })
    # Counted findings first so the cap never hides them behind out-of-scope ones.
    findings.sort(key=lambda f: bool(f.get("out_of_scope")))
    outside = sum(1 for f in findings if f.get("out_of_scope"))
    return counts, findings[:limit] if limit is not None else findings, outside
