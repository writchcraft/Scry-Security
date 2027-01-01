"""Portable exports with HTML escaping and spreadsheet formula neutralisation."""

import csv
import io
import json
from html import escape
from typing import Literal

from eventscope_security.reports.incident_report import IncidentReport


def csv_safe(value: object) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("\t", "\r", "\n")) or text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def export_report(report: IncidentReport, format: Literal["json", "csv", "html"]) -> str:
    if format == "json":
        return report.model_dump_json(indent=2) + "\n"
    if format == "csv":
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(
            [
                "incident_id",
                "title",
                "status",
                "synthetic",
                "analyst",
                "summary",
                "analyst_findings",
                "event_id",
                "timestamp_utc",
                "host",
                "operating_system",
                "event_type",
                "outcome",
                "username",
                "source_ip",
                "destination_ip",
                "event_source",
                "native_event_id",
                "raw_evidence_json",
                "normalised_details_json",
            ]
        )
        for event in report.timeline:
            writer.writerow(
                [
                    csv_safe(value)
                    for value in [
                        report.incident_id,
                        report.title,
                        report.status.value,
                        report.synthetic,
                        report.analyst,
                        report.summary,
                        report.analyst_findings,
                        event.event_id,
                        event.timestamp.isoformat(),
                        event.hostname,
                        event.operating_system.value,
                        event.event_type,
                        event.outcome.value,
                        event.username,
                        event.source_ip,
                        event.destination_ip,
                        event.source,
                        event.native_event_id,
                        json.dumps(event.raw, ensure_ascii=False),
                        json.dumps(event.details, ensure_ascii=False),
                    ]
                ]
            )
        return output.getvalue()
    if format != "html":
        raise ValueError("Unsupported report format")

    def list_html(values: list[str]) -> str:
        return "<ul>" + "".join(f"<li>{escape(value)}</li>" for value in values) + "</ul>"

    rows = "".join(
        "<tr>"
        + (
            "".join(
                f"<td>{escape(str(value))}</td>"
                for value in [
                    event.timestamp.isoformat(),
                    event.hostname,
                    event.operating_system.value,
                    event.event_type,
                    event.username or "Unavailable",
                    event.source_ip or "Unavailable",
                ]
            )
        )
        + "</tr>"
        for event in report.timeline
    )
    label = "Synthetic lab investigation" if report.synthetic else "Security investigation"
    evidence = escape(
        json.dumps(
            [event.model_dump(mode="json") for event in report.timeline],
            indent=2,
            ensure_ascii=False,
        )
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>{escape(report.title)} · EventScope-Security</title>"
        "<style>*{box-sizing:border-box}body{margin:0;background:#eef3f8;color:#15243a;"
        "font:15px/1.6 'Segoe UI',system-ui,sans-serif}"
        "header{background:#0a111b;color:#e7effb;padding:34px max(28px,calc(50% - 500px)) 30px;"
        "border-bottom:4px solid #43d6e9}"
        "main{max-width:1056px;margin:0 auto;padding:12px 28px 48px}"
        "header p{margin:0;color:#b4c4d9}header .brand{color:#e7effb;font-size:17px}"
        "h1{margin:22px 0 10px;font-size:30px;line-height:1.25}"
        "h2{margin:32px 0 8px;font-size:19px}h3{font-size:15px}"
        ".label{display:inline-block;margin-top:18px;padding:2px 12px;border-radius:20px;"
        "background:#402e25;color:#ffbd73;font-weight:600}"
        ".note{background:#fff;border:1px solid #cbd7e5;border-radius:8px;padding:14px 18px}"
        ".scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;background:#fff;"
        "font-size:13px}th,td{border-bottom:1px solid #d6e0ec;padding:9px 12px;text-align:left;"
        "overflow-wrap:anywhere}th{background:#dfe8f2}"
        "pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#fff;border:1px solid #cbd7e5;"
        "border-radius:8px;padding:18px;font:12px/1.5 Consolas,monospace}summary{cursor:pointer}"
        "@media print{body{background:#fff}header{print-color-adjust:exact}}</style></head><body>"
        f'<header><p class="brand"><strong>EventScope</strong>-Security</p>'
        f"<h1>{escape(report.title)}</h1>"
        f"<p>Incident {report.incident_id}<br>"
        f"Created {report.created_at.isoformat()} · Status {escape(report.status.value)}<br>"
        f'Analyst: {escape(report.analyst)}</p><p class="label">{label}</p></header>'
        "<main><h2>Incident summary</h2>"
        f'<p>{escape(report.summary)}</p><p class="note">{escape(report.assessment)}</p>'
        "<h2>Affected scope</h2>"
        + list_html(
            [
                f"Hosts: {', '.join(report.affected_hosts)}",
                f"Operating systems: {', '.join(report.operating_systems)}",
                f"Accounts: {', '.join(report.accounts) or 'Unavailable'}",
                f"Source addresses: {', '.join(report.source_addresses) or 'Unavailable'}",
                "Destination addresses: "
                f"{', '.join(report.destination_addresses) or 'Unavailable'}",
            ]
        )
        + "<h2>Observed evidence</h2>"
        + list_html(report.observed_evidence)
        + f"<h2>Analyst interpretation</h2><p>{escape(report.analyst_findings)}</p>"
        + "<h2>Detection context</h2>"
        + (
            "".join(
                f"<h3>{escape(alert.rule_id)}</h3><pre>"
                f"{escape(json.dumps(alert.context, indent=2, ensure_ascii=False))}</pre>"
                for alert in report.alerts
                if alert.context
            )
            or "<p>No additional host-policy context was recorded for these detections.</p>"
        )
        + "<h2>Possible false positives</h2>"
        + list_html(report.possible_false_positives)
        + "<h2>Recommended defensive actions</h2>"
        + list_html(report.recommended_actions)
        + "<h2>ATT&amp;CK references</h2>"
        + list_html(report.mitre_techniques or ["No automatic mapping"])
        + '<h2>Event timeline (UTC)</h2><div class="scroll"><table>'
        "<thead><tr><th>Time</th><th>Host</th><th>OS</th>"
        "<th>Event</th><th>Account</th><th>Source</th></tr></thead><tbody>"
        + rows
        + "</tbody></table></div>"
        "<h2>Retained evidence</h2><details><summary>"
        "Native and normalised event snapshots</summary>"
        f"<pre>{evidence}</pre></details></main></body></html>\n"
    )
