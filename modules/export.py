"""Turn saved reports into a standalone, printable HTML file."""

import json
from html import escape

STYLE = """body{font:15px/1.5 system-ui,sans-serif;max-width:52em;margin:2em auto;padding:0 1em;color:#1b1f27}
h2{font-size:1.1em;border-top:1px solid #ccc;padding-top:1em;overflow-wrap:anywhere}
pre{background:#f4f5f7;padding:1em;white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}
small{color:#5d6676}"""


def to_html(entries, path):
    parts = ['<!doctype html><html lang="en"><meta charset="utf-8">',
             f"<title>CSI report</title><style>{STYLE}</style><h1>CSI report</h1>",
             "<p><small>May contain sensitive values. Share with care.</small></p>"]
    for entry in entries:
        result = entry.get("result") or {}
        parts.append(f"<h2>{escape(str(entry.get('type')))}: {escape(str(entry.get('input')))}</h2>"
                     f"<small>{escape(str(entry.get('timestamp')))}</small>")
        findings = result.get("findings", [])
        if findings:
            parts.append("<ul>" + "".join(
                f"<li><b>{escape(f['level'].capitalize())}:</b> {escape(f['title'])}. "
                f"{escape(f['advice'])}</li>" for f in findings) + "</ul>")
        parts.append(f"<pre>{escape(json.dumps(result, ensure_ascii=False, indent=2))}</pre>")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))
