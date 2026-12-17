"""Génération du rapport de mission (Markdown + HTML) depuis le workspace MSA."""

from __future__ import annotations

import html as html_mod
import os
from datetime import datetime, timezone

from .storage import Workspace

SEVERITY_LABELS = {
    "critical": "Critique", "high": "Élevée", "medium": "Moyenne",
    "low": "Faible", "info": "Info",
}
SEVERITY_COLORS = {
    "critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309",
    "low": "#1d4ed8", "info": "#374151",
}
STATUS_LABELS = {
    "open": "Ouvert", "confirmed": "Confirmé",
    "fixed": "Corrigé", "false-positive": "Faux positif",
}


def _cvss(score: float) -> str:
    return f"{score:.1f}" if score else "—"


def _fmt_cvss_md(score: float) -> str:
    return f"{score:.1f}" if score else "—"


def build_markdown(ws: Workspace) -> str:
    data = ws.data
    findings = ws.sorted_findings()
    counts = {s: 0 for s in SEVERITY_LABELS}
    for f in findings:
        counts[f["severity"]] += 1

    lines: list[str] = []
    lines.append(f"# Rapport de mission — {data['name'] or 'sans nom'}")
    lines.append("")
    if data["description"]:
        lines.append(f"> {data['description']}")
        lines.append("")
    lines.append(f"*Généré le {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} par MSA*")
    lines.append("")
    lines.append("## Synthèse")
    lines.append("")
    lines.append("| Sévérité | Nombre |")
    lines.append("|---|---|")
    for sev, label in SEVERITY_LABELS.items():
        lines.append(f"| {label} | {counts[sev]} |")
    lines.append(f"| **Total** | **{len(findings)}** |")
    lines.append("")

    lines.append("## Vulnérabilités")
    lines.append("")
    if findings:
        lines.append("| # | Constat | Sévérité | CVSS | CVE | Cible | Statut |")
        lines.append("|---|---|---|---|---|---|---|")
        for i, f in enumerate(findings, 1):
            lines.append(
                f"| {i} | {f['title']} | {SEVERITY_LABELS[f['severity']]} "
                f"| {_cvss(f['cvss'])} | {f['cve'] or '—'} | `{f['target'] or '—'}` "
                f"| {STATUS_LABELS[f['status']]} |"
            )
        lines.append("")
        lines.append("## Détail")
        for i, f in enumerate(findings, 1):
            lines.append("")
            lines.append(f"### {i}. {f['title']}")
            lines.append("")
            lines.append(f"- **Sévérité :** {SEVERITY_LABELS[f['severity']]} — **CVSS :** {_cvss(f['cvss'])}"
                         + (f" — **CVE :** [{f['cve']}](https://nvd.nist.gov/vuln/detail/{f['cve']})" if f["cve"] else ""))
            lines.append(f"- **Cible :** `{f['target'] or '—'}` — **Statut :** {STATUS_LABELS[f['status']]}")
            if f["cause"]:
                lines.append(f"- **Cause :** {f['cause']}")
            if f["consequence"]:
                lines.append(f"- **Conséquence :** {f['consequence']}")
            if f["fix"]:
                lines.append(f"- **Correction :** {f['fix']}")
            if f["evidence"]:
                lines.append("")
                lines.append("**Preuve :**")
                lines.append("")
                lines.append("```")
                lines.append(f["evidence"][:1500])
                lines.append("```")
    else:
        lines.append("Aucun constat enregistré (`msa finding add …`).")
    lines.append("")

    lines.append("## Périmètre autorisé")
    lines.append("")
    if data["scope"]:
        for pattern in data["scope"]:
            lines.append(f"- `{pattern}`")
    else:
        lines.append("*Aucun périmètre défini — utilisez `msa scope add`.*")
    lines.append("")

    lines.append("## Cibles")
    lines.append("")
    if data["targets"]:
        lines.append("| Cible | Description | Ajoutée |")
        lines.append("|---|---|---|")
        for t in data["targets"]:
            lines.append(f"| `{t['host']}` | {t['label'] or '—'} | {t['added_at']} |")
    else:
        lines.append("Aucune cible enregistrée (`msa target add …`).")
    lines.append("")

    lines.append("## Notes de mission")
    lines.append("")
    if data["notes"]:
        for note in data["notes"]:
            tags = " ".join(f"`#{tag}`" for tag in note["tags"])
            lines.append(f"- **[{note['id']}]** ({note['added_at']}) {note['text']} {tags}")
    else:
        lines.append("Aucune note (`msa note add \"…\"`).")
    lines.append("")
    return "\n".join(lines)


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>MSA — {name}</title>
<style>
  body {{ font-family: -apple-system, 'Segoe UI', Roboto, sans-serif; margin: 0;
         background: #0f172a; color: #e2e8f0; }}
  .wrap {{ max-width: 1000px; margin: 0 auto; padding: 24px; }}
  h1, h2, h3 {{ color: #f8fafc; }}
  code {{ background: #1e293b; padding: 1px 6px; border-radius: 5px; }}
  pre {{ background: #020617; border: 1px solid #334155; border-radius: 8px; padding: 12px;
         overflow-x: auto; font-size: 13px; }}
  table {{ border-collapse: collapse; width: 100%; margin: 12px 0 28px; font-size: 14px; }}
  th, td {{ border: 1px solid #334155; padding: 8px 10px; text-align: left; }}
  th {{ background: #1e293b; }}
  .badge {{ display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px;
            font-weight: 600; color: #fff; }}
  .finding {{ background: #1e293b; border-radius: 12px; padding: 16px 20px; margin: 14px 0; }}
  a {{ color: #7dd3fc; }}
</style>
</head>
<body><div class="wrap">
<h1>Rapport de mission — {name}</h1>
<p>{description}</p>
<h2>Vulnérabilités ({total})</h2>
<table>
<thead><tr><th>#</th><th>Constat</th><th>Sévérité</th><th>CVSS</th><th>CVE</th><th>Cible</th><th>Statut</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
<h2>Détail</h2>
{details}
<h2>Périmètre autorisé</h2>
<ul>{scope}</ul>
<h2>Cibles</h2>
<ul>{targets}</ul>
<h2>Notes de mission</h2>
<ul>{notes}</ul>
<p>Généré par MSA le {now}.</p>
</div></body></html>
"""


def build_html(ws: Workspace) -> str:
    esc = html_mod.escape
    rows, details = [], []
    for i, f in enumerate(ws.sorted_findings(), 1):
        color = SEVERITY_COLORS[f["severity"]]
        rows.append(
            f"<tr><td>{i}</td><td>{esc(f['title'])}</td>"
            f'<td><span class="badge" style="background:{color}">{SEVERITY_LABELS[f["severity"]]}</span></td>'
            f"<td>{_cvss(f['cvss'])}</td><td>{esc(f['cve'] or '—')}</td>"
            f"<td><code>{esc(f['target'] or '—')}</code></td><td>{STATUS_LABELS[f['status']]}</td></tr>"
        )
        parts = [
            f'<div class="finding" style="border-left:6px solid {color}">',
            f"<h3>{i}. {esc(f['title'])} "
            f'<span class="badge" style="background:{color}">{SEVERITY_LABELS[f["severity"]]}</span></h3>',
        ]
        if f["cve"]:
            parts.append(f'<p><b>CVE :</b> <a href="https://nvd.nist.gov/vuln/detail/{esc(f["cve"])}">'
                         f'{esc(f["cve"])}</a> — <b>CVSS :</b> {_cvss(f["cvss"])}</p>')
        if f["target"]:
            parts.append(f'<p><b>Cible :</b> <code>{esc(f["target"])}</code></p>')
        if f["cause"]:
            parts.append(f"<p><b>Cause :</b> {esc(f['cause'])}</p>")
        if f["consequence"]:
            parts.append(f"<p><b>Conséquence :</b> {esc(f['consequence'])}</p>")
        if f["fix"]:
            parts.append(f"<p><b>Correction :</b> {esc(f['fix'])}</p>")
        if f["evidence"]:
            parts.append(f"<pre>{esc(f['evidence'][:1500])}</pre>")
        parts.append("</div>")
        details.append("\n".join(parts))
    scope_items = "".join(f"<li><code>{esc(s)}</code></li>" for s in ws.data["scope"]) or "<li>Aucun</li>"
    target_items = "".join(
        f"<li><code>{esc(t['host'])}</code> — {esc(t['label'] or '')}</li>" for t in ws.data["targets"]
    ) or "<li>Aucune</li>"
    note_items = "".join(
        f"<li><b>[{n['id']}]</b> {esc(n['text'])} <i>({n['added_at']})</i></li>" for n in ws.data["notes"]
    ) or "<li>Aucune</li>"
    return HTML_TEMPLATE.format(
        name=esc(ws.data["name"] or "sans nom"),
        description=esc(ws.data["description"] or ""),
        total=len(ws.data["findings"]),
        rows="\n".join(rows),
        details="\n".join(details) or "<p>Aucun constat.</p>",
        scope=scope_items,
        targets=target_items,
        notes=note_items,
        now=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )


def write_report(ws: Workspace, output_dir: str | None = None) -> dict:
    output_dir = output_dir or os.path.join(ws.root, "msa-report")
    os.makedirs(output_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    base = os.path.join(output_dir, f"msa-{(ws.data['name'] or 'projet').replace(' ', '_')}-{stamp}")
    paths = {}
    with open(f"{base}.md", "w", encoding="utf-8") as fh:
        fh.write(build_markdown(ws))
    paths["md"] = f"{base}.md"
    with open(f"{base}.html", "w", encoding="utf-8") as fh:
        fh.write(build_html(ws))
    paths["html"] = f"{base}.html"
    return paths
