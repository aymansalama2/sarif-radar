"""Summarize SARIF reports locally."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def _severity(result: dict, rule: dict) -> str:
    properties = result.get("properties", {}) or {}
    value = properties.get("security-severity", rule.get("properties", {}).get("security-severity"))
    if value is not None:
        try:
            score = float(value)
            return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
        except (TypeError, ValueError):
            pass
    return str(result.get("level", "warning")).lower()


def summarize(report: dict) -> dict:
    counts: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    findings: list[dict] = []
    for run in report.get("runs", []):
        rule_map = {item.get("id", ""): item for item in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "unknown")
            severity = _severity(result, rule_map.get(rule_id, {}))
            counts[severity] += 1
            rules[rule_id] += 1
            locations = result.get("locations", [])
            uri = locations[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri") if locations else None
            findings.append({
                "rule": rule_id,
                "severity": severity,
                "message": result.get("message", {}).get("text", ""),
                "uri": uri,
            })
    return {"total": len(findings), "by_severity": dict(sorted(counts.items())), "by_rule": dict(rules.most_common()), "findings": findings}


def markdown(summary: dict) -> str:
    lines = ["# SARIF Radar", "", f"Total findings: {summary['total']}", "", "## Severity", ""]
    for severity, count in summary["by_severity"].items():
        lines.append(f"- {severity}: {count}")
    lines += ["", "## Findings", "", "| Severity | Rule | Location | Message |", "|---|---|---|---|"]
    for item in summary["findings"]:
        message = item["message"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {item['severity']} | {item['rule']} | {item['uri'] or '-'} | {message} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args()
    summary = summarize(json.loads(args.path.read_text(encoding="utf-8")))
    print(json.dumps(summary, indent=2))
    if args.markdown:
        args.markdown.write_text(markdown(summary), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
