"""Printable, self-contained HTML reports (RTL for Arabic). Browsers can 'Save as PDF', which
shapes Arabic correctly without shipping fonts. All dynamic text is HTML-escaped."""
from html import escape

from app import config
from app.i18n import t
from app.services.common import render

CSS = """
body{font-family:'Segoe UI',Tahoma,Arial,sans-serif;color:#14202e;margin:0;padding:32px;background:#fff;line-height:1.6}
.wrap{max-width:820px;margin:auto}h1{font-size:24px;margin:0 0 4px}h2{font-size:16px;border-bottom:2px solid #1b9e8c;padding-bottom:4px;margin-top:28px}
.muted{color:#5a6b7d;font-size:12px}.score{font-size:54px;font-weight:800}.HIGH{color:#c62828}.MEDIUM{color:#b26a00}.LOW{color:#1b7f6e}
table{width:100%;border-collapse:collapse;margin-top:8px}td,th{padding:6px 8px;border-bottom:1px solid #dde4ec;text-align:start;font-size:13px}
.bar{height:8px;background:#e8eef4;border-radius:4px;overflow:hidden}.bar i{display:block;height:100%;background:#1b9e8c}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;border:1px solid currentColor}
ul{padding-inline-start:20px}code{background:#eef3f8;padding:1px 5px;border-radius:4px;word-break:break-all;font-size:11px}
.note{background:#fff7e0;border-inline-start:4px solid #e0a800;padding:8px 12px;font-size:12px;margin-top:24px}
@media print{body{padding:0}}
"""


def _page(lang: str, title: str, body: str) -> str:
    d = "rtl" if lang == "ar" else "ltr"
    return (f'<!doctype html><html lang="{lang}" dir="{d}"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{escape(title)}</title>'
            f"<style>{CSS}</style></head><body><div class=\"wrap\">{body}"
            f'<div class="note">{escape(t("report.limits", lang))}</div></div></body></html>')


def _items(stored, lang):
    rows = render(stored, lang)
    return "<ul>" + "".join(f"<li>{escape(r['text'])}</li>" for r in rows) + "</ul>" if rows else ""


def assessment_report(row: dict, user_name: str, lang: str) -> str:
    risk = row["risk"]
    body = (f'<h1>{escape(t("report.title", lang))}</h1>'
            f'<div class="muted">{escape(t("report.user", lang))}: {escape(user_name)} · '
            f'{escape(t("report.generated", lang))}: {escape(row["created_at"][:19])} UTC · '
            f'{escape(t("kind." + row["kind"], lang))} #{row["id"]}</div>'
            f'<div class="score {risk}">{row["score"]}<span style="font-size:18px">/100</span></div>'
            f'<div><span class="badge {risk}">{escape(t("level." + risk, lang))}</span> '
            f'<span class="muted">{escape(row["subject"])}</span></div>'
            f'<h2>{escape(t("report.findings", lang))}</h2>{_items(row["findings"], lang)}'
            f'<h2>{escape(t("report.recs", lang))}</h2>{_items(row["recommendations"], lang)}')
    return _page(lang, t("report.title", lang), body)


def risk_report(summary: dict, user_name: str, recent: list[dict], lang: str) -> str:
    risk = summary["risk"] or "LOW"
    rows = ""
    for d in summary["domains"]:
        label = escape(t("domain." + d["key"], lang))
        if d["assessed"]:
            rows += (f'<tr><td>{label}</td><td style="width:40%"><div class="bar"><i style="width:{d["score"]}%"></i></div></td>'
                     f'<td class="{d["risk"]}">{d["score"]} · {escape(t("level." + d["risk"], lang))}</td></tr>')
        else:
            rows += f'<tr><td>{label}</td><td></td><td class="muted">{escape(t("report.not_assessed", lang))}</td></tr>'
    pri = "".join(f'<li>{escape(t(p["code"], lang, **p.get("params", {})))} '
                  f'<span class="muted">({escape(t("domain." + p["domain"], lang))})</span></li>'
                  for p in summary["priorities"])
    hist = "".join(f'<tr><td>{escape(r["created_at"][:16])}</td><td>{escape(t("kind." + r["kind"], lang))}</td>'
                   f'<td class="{r["risk"]}">{r["score"]}</td></tr>' for r in recent)
    body = (f'<h1>{escape(t("report.title", lang))}</h1>'
            f'<div class="muted">{escape(t("report.user", lang))}: {escape(user_name)} · '
            f'VIP Shield v{config.VERSION}</div>'
            f'<h2>{escape(t("report.overall", lang))}</h2>'
            f'<div class="score {risk}">{summary["score"]}<span style="font-size:18px">/100</span></div>'
            f'<div class="muted">{escape(t("report.coverage", lang))}: {summary["coverage"]}%</div>'
            f'<h2>{escape(t("report.domains", lang))}</h2><table>{rows}</table>'
            f'<h2>{escape(t("report.priorities", lang))}</h2><ol>{pri}</ol>'
            f'<h2>{escape(t("report.history", lang))}</h2><table>{hist}</table>')
    return _page(lang, t("report.title", lang), body)


def case_report(case: dict, official_name: str, lang: str) -> str:
    sig = render(case["signals"], lang)
    body = (f'<h1>{escape(t("report.title", lang))}</h1>'
            f'<div class="muted">{escape(t("kind.identity", lang))} #{case["id"]} · {escape(case["created_at"][:19])} UTC · '
            f'{escape(t("report.status", lang))}: {escape(case["status"])}</div>'
            f'<h2>{escape(official_name)} → {escape(case["platform"])}</h2>'
            f'<div class="score {"HIGH" if case["score"] >= 70 else "MEDIUM" if case["score"] >= 35 else "LOW"}">{case["score"]}</div>'
            f'<h2>{escape(t("report.signals", lang))}</h2><ul>' + "".join(f'<li>{escape(s["text"])}</li>' for s in sig) + "</ul>"
            f'<h2>{escape(t("report.evidence", lang))}</h2><code>{escape(case["evidence_hash"])}</code>'
            f'<pre style="white-space:pre-wrap;font-size:11px;background:#f4f7fa;padding:8px;border-radius:6px">'
            f'{escape(case["payload_json"])}</pre>')
    return _page(lang, t("report.title", lang), body)


def incident_report(inc: dict, steps: list[dict], lang: str) -> str:
    rows = "".join(f'<tr><td>{"✔" if s["done"] else "○"}</td><td>{escape(t(s["code"], lang))}</td>'
                   f'<td class="muted">{escape(t("report.done", lang) if s["done"] else t("report.todo", lang))}</td></tr>'
                   for s in steps)
    body = (f'<h1>{escape(t("report.title", lang))}</h1>'
            f'<div class="muted">{escape(t("inc.type." + inc["type"], lang))} · #{inc["id"]} · '
            f'{escape(inc["created_at"][:19])} UTC · {escape(t("report.status", lang))}: {escape(inc["status"])}</div>'
            f'<h2>{escape(t("report.progress", lang))}: {inc["progress"]}%</h2>'
            f'<div class="bar"><i style="width:{inc["progress"]}%"></i></div>'
            f'<h2>{escape(t("report.steps", lang))}</h2><table>{rows}</table>'
            + (f'<p class="muted">{escape(inc["notes"])}</p>' if inc["notes"] else ""))
    return _page(lang, t("report.title", lang), body)
