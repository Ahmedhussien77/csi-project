"""
Small helper to append scan results to a local reports.json file,
so every check done in the app is kept with a timestamp.
"""

import json
import os
from datetime import datetime

REPORTS_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports.json")


def save_report(report_type: str, input_value: str, result: dict):
    """Append one report entry to reports.json (creates the file if needed)."""
    entry = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "type": report_type,
        "input": input_value,
        "result": result,
    }

    # an unreadable file raises here, so existing history is never overwritten
    data = list(reversed(load_reports()))

    data.append(entry)

    with open(REPORTS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    return REPORTS_FILE


def load_reports():
    """All saved reports, newest first."""
    if not os.path.exists(REPORTS_FILE):
        return []
    with open(REPORTS_FILE, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("expected a list of reports")
    return [e for e in reversed(data) if isinstance(e, dict)]


def latest(report_type: str, input_value: str):
    """Newest saved report for this target, or None."""
    try:
        entries = load_reports()
    except (OSError, ValueError):
        return None
    return next((e for e in entries if e.get("type") == report_type
                 and e.get("input") == input_value and isinstance(e.get("result"), dict)), None)


def delete_report(entry: dict):
    data = list(reversed(load_reports()))
    if entry in data:
        data.remove(entry)
    with open(REPORTS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
