"""Interface en ligne de commande de MSA."""

from __future__ import annotations

import argparse
import subprocess
import sys
import webbrowser

from . import cheats, report, toolsdb
from .storage import FINDING_STATUSES, SEVERITIES, Workspace

GREEN, RED, YELLOW, CYAN, DIM = "\033[32m", "\033[31m", "\033[33m", "\033[36m", "\033[2m"
BOLD, RESET = "\033[1m", "\033[0m"
SEV_COLORS = {
    "critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m",
    "low": "\033[34m", "info": "\033[90m",
}


def _c(text: str, color: str) -> str:
    return f"{color}{text}{RESET}"


def _need_workspace() -> Workspace:
    return Workspace.load()


# ---------------------------------------------------------------- commandes

def cmd_init(args) -> int:
    try:
        ws = Workspace.init(args.name, args.description or "")
    except FileExistsError as exc:
        print(_c(str(exc), RED))
        return 1
    print(_c(f"✔ Workspace MSA initialisé : {args.name}", GREEN))
    print(f"  {DIM}{ws.path}{RESET}")
    print("\nProchaines étapes :")
    print("  msa scope add exemple.com        # définis TON périmètre autorisé")
    print("  msa target add www.exemple.com   # ajoute tes cibles")
    print("  msa note add 'Premier contact'   # journal de mission")
    return 0


def cmd_status(args) -> int:
    ws = _need_workspace()
    data = ws.data
    counts = {s: 0 for s in SEVERITIES}
    for f in data["findings"]:
        counts[f["severity"]] += 1
    print(_c(f"\nMSA — {data['name'] or 'projet sans nom'}", BOLD))
    if data["description"]:
        print(f"  {data['description']}")
    print(f"  {DIM}{ws.path}{RESET}\n")
    print(f"  Périmètre : {len(data['scope'])} entrée(s)   Cibles : {len(data['targets'])}"
          f"   Notes : {len(data['notes'])}   Constats : {len(data['findings'])}")
    print(f"  Constats : " + "  ".join(f"{s}={n}" for s, n in counts.items() if n))
    if not data["scope"]:
        print(_c("\n  ⚠ Aucun périmètre défini : 'msa run' refusera d'exécuter quoi que ce soit."
                 "\n    Ajoute tes cibles autorisées avec : msa scope add <domaine|ip|cidr>", YELLOW))
    print()
    return 0


def cmd_target(args) -> int:
    ws = _need_workspace()
    if args.target_cmd == "add":
        try:
            target = ws.target_add(args.host, args.label or "")
        except ValueError as exc:
            print(_c(str(exc), RED))
            return 1
        ws.save()
        state = "dans le périmètre" if ws.in_scope(args.host) else "HORS PÉRIMÈTRE (msa scope add …)"
        color = GREEN if ws.in_scope(args.host) else YELLOW
        print(_c(f"✔ Cible ajoutée : {target['host']} ({state})", color))
        return 0
    if args.target_cmd == "rm":
        if ws.target_remove(args.host):
            ws.save()
            print(_c(f"✔ Cible retirée : {args.host}", GREEN))
            return 0
        print(_c(f"Cible introuvable : {args.host}", RED))
        return 1
    if not ws.data["targets"]:
        print("Aucune cible. Ajoute-en une : msa target add <host>")
        return 0
    for t in ws.data["targets"]:
        flag = _c("✔", GREEN) if ws.in_scope(t["host"]) else _c("✘ hors scope", YELLOW)
        print(f"  {flag} {t['host']}" + (f" — {t['label']}" if t["label"] else ""))
    return 0


def cmd_scope(args) -> int:
    ws = _need_workspace()
    if args.scope_cmd == "add":
        if ws.scope_add(args.pattern):
            ws.save()
            print(_c(f"✔ Périmètre : +{args.pattern}", GREEN))
        else:
            print(_c("Déjà présent dans le périmètre.", YELLOW))
        return 0
    if args.scope_cmd == "rm":
        if ws.scope_remove(args.pattern):
            ws.save()
            print(_c(f"✔ Périmètre : -{args.pattern}", GREEN))
            return 0
        print(_c("Entrée introuvable dans le périmètre.", RED))
        return 1
    if args.scope_cmd == "check":
        print(_c("DANS LE PÉRIMÈTRE", GREEN) if ws.in_scope(args.host)
              else _c("HORS PÉRIMÈTRE", RED))
        return 0
    if not ws.data["scope"]:
        print("Périmètre vide. Exemple : msa scope add *.exemple.com   |   msa scope add 10.10.0.0/24")
        return 0
    print("Périmètre autorisé :")
    for pattern in ws.data["scope"]:
        print(f"  - {pattern}")
    return 0


def cmd_note(args) -> int:
    ws = _need_workspace()
    if args.note_cmd == "add":
        note = ws.note_add(args.text, args.tag or [])
        ws.save()
        print(_c(f"✔ Note [{note['id']}] enregistrée.", GREEN))
        return 0
    if args.note_cmd == "rm":
        if ws.note_remove(args.id):
            ws.save()
            print(_c(f"✔ Note [{args.id}] supprimée.", GREEN))
            return 0
        print(_c(f"Note [{args.id}] introuvable.", RED))
        return 1
    notes = ws.data["notes"]
    if args.tag:
        notes = [n for n in notes if args.tag[0] in n["tags"]]
    if args.search:
        needle = args.search.lower()
        notes = [n for n in notes if needle in n["text"].lower()
                 or any(needle in t for t in n["tags"])]
    if not notes:
        print("Aucune note correspondante.")
        return 0
    for note in reversed(notes):
        tags = " ".join(_c(f"#{t}", CYAN) for t in note["tags"])
        print(f"  [{note['id']}] {DIM}{note['added_at']}{RESET} {note['text']} {tags}")
    return 0


def cmd_finding(args) -> int:
    ws = _need_workspace()
    if args.finding_cmd == "add":
        finding = ws.finding_add(
            title=args.title, severity=args.severity, target=args.target or "",
            cvss=args.cvss or 0.0, cve=args.cve or "",
            cause=args.cause or "", consequence=args.consequence or "",
            fix=args.fix or "", evidence=args.evidence or "",
        )
        ws.save()
        print(_c(f"✔ Constat [{finding['id']}] enregistré : {finding['title']}", GREEN))
        return 0
    if args.finding_cmd == "set":
        if args.id is None and args.title is not None:
            try:
                args.id = int(args.title)
            except ValueError:
                args.id = None
        if args.id is None:
            print(_c("Identifiant requis : msa finding set <id> --status <statut>", RED))
            return 1
        try:
            finding = ws.finding_set_status(args.id, args.status)
        except ValueError as exc:
            print(_c(str(exc), RED))
            return 1
        if finding is None:
            print(_c(f"Constat [{args.id}] introuvable.", RED))
            return 1
        ws.save()
        print(_c(f"✔ Constat [{args.id}] → {args.status}", GREEN))
        return 0
    findings = ws.sorted_findings()
    if args.severity:
        findings = [f for f in findings if f["severity"] == args.severity]
    if not findings:
        print("Aucun constat. Exemple : msa finding add 'XSS stockée' --severity high --target /commentaires")
        return 0
    for f in findings:
        color = SEV_COLORS[f["severity"]]
        cvss = f"CVSS {f['cvss']:.1f}" if f["cvss"] else "CVSS —"
        cve = f" {f['cve']}" if f["cve"] else ""
        sev = f"{f['severity'].upper():8}"
        print(f"  [{f['id']:>3}] {f['status']:14} {_c(sev, color)} {cvss}{cve}  {f['title']}")
    return 0


def cmd_report(args) -> int:
    ws = _need_workspace()
    paths = report.write_report(ws, args.output)
    for kind, path in paths.items():
        print(_c(f"✔ Rapport {kind.upper()} : {path}", GREEN))
    if args.open:
        webbrowser.open(f"file://{paths['html']}")
    return 0


def cmd_tools(args) -> int:
    rows = toolsdb.inventory()
    distro = toolsdb.detect_distro()
    print(f"\nOutils pentest — détection {distro}\n")
    width = max(len(r["name"]) for r in rows)
    missing = []
    for row in rows:
        if row["installed"]:
            version = f" {DIM}{row['version']}{RESET}" if row["version"] else ""
            print(f"  {_c('✔', GREEN)} {row['name']:<{width}}  {row['role']}{version}")
        else:
            missing.append(row)
            print(f"  {_c('✘', RED)} {row['name']:<{width}}  {row['role']}")
    if missing and not args.installed_only:
        print(f"\nInstallation des {len(missing)} outil(s) manquant(s) ({distro}) :")
        for row in missing:
            print(f"  {toolsdb.install_command(row['name'])}")
    print()
    return 0


def cmd_cheat(args) -> int:
    results = cheats.search(args.query or "", args.category)
    if args.list_cats:
        print("Catégories : " + ", ".join(cheats.categories()))
        return 0
    if not results:
        print("Aucune commande trouvée. Essaie : recon, web, reseau, passwd, privesc, divers")
        return 0
    current = None
    for entry in results:
        if entry["cat"] != current:
            current = entry["cat"]
            print(f"\n{_c(current.upper(), BOLD)}")
        print(f"  {_c(entry['name'], CYAN)}")
        print(f"    {entry['cmd']}")
        tags = " ".join(_c(f"#{t}", DIM) for t in entry["tags"])
        print(f"    {tags}\n")
    return 0


def cmd_run(args) -> int:
    """Garde-fou de périmètre : refuse d'exécuter un outil sur une cible hors scope."""
    ws = _need_workspace()
    target = args.target
    if not ws.data["scope"]:
        print(_c("REFUSÉ : aucun périmètre défini. Déclare d'abord tes cibles autorisées :\n"
                 "  msa scope add <domaine|ip|cidr>", RED))
        return 2
    if not ws.in_scope(target):
        print(_c(f"REFUSÉ : {target} est HORS PÉRIMÈTRE. Le garde-fou MSA bloque l'exécution.\n"
                 f"Si cette cible est bien autorisée : msa scope add {target}", RED))
        return 2
    command = " ".join(args.command).replace("{cible}", target).replace("{target}", target)
    print(_c(f"✔ {target} est dans le périmètre. Exécution :\n  {command}\n", DIM))
    try:
        proc = subprocess.run(command, shell=True)
    except KeyboardInterrupt:
        print("\nInterrompu.")
        return 130
    note = ws.note_add(f"[run] {command}", tags=["run"])
    ws.save()
    print(_c(f"\n✔ Commande journalisée dans la note [{note['id']}].", DIM))
    return proc.returncode


# ---------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="msa",
        description="MSA — Mobile Security Assistant : poste de commandement CLI pour pentesters "
                    "(workspace, notes, constats, rapport final, inventaire d'outils, cheat-sheet, "
                    "garde-fou de périmètre).",
    )
    sub = parser.add_subparsers(dest="cmd")

    p = sub.add_parser("init", help="Initialiser un workspace MSA dans le dossier courant")
    p.add_argument("name", help="Nom du projet / de la mission")
    p.add_argument("-d", "--description", help="Description courte de la mission")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("status", help="Résumé du projet courant")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("target", help="Gérer les cibles (add | rm | list)")
    p.add_argument("target_cmd", choices=["add", "rm", "list"], nargs="?", default="list")
    p.add_argument("host", nargs="?", help="Hôte de la cible")
    p.add_argument("-l", "--label", help="Description de la cible")
    p.set_defaults(func=cmd_target)

    p = sub.add_parser("scope", help="Périmètre autorisé (add | rm | list | check)")
    p.add_argument("scope_cmd", choices=["add", "rm", "list", "check"], nargs="?", default="list")
    p.add_argument("pattern", nargs="?", help="Domaine (*.exemple.com), IP ou CIDR")
    p.set_defaults(func=cmd_scope)

    p = sub.add_parser("note", help="Notes de mission (add | rm | list)")
    p.add_argument("note_cmd", choices=["add", "rm", "list"], nargs="?", default="list")
    p.add_argument("text", nargs="?", help="Texte de la note (pour add)")
    p.add_argument("--id", type=int, help="Identifiant de note (pour rm)")
    p.add_argument("-t", "--tag", action="append", help="Étiquette (répétable)")
    p.add_argument("-s", "--search", help="Filtrer les notes par mot-clé")
    p.set_defaults(func=cmd_note)

    p = sub.add_parser("finding", help="Constats de vulnérabilités (add | set | list)")
    p.add_argument("finding_cmd", choices=["add", "set", "list"], nargs="?", default="list")
    p.add_argument("title", nargs="?", help="Titre du constat (pour add)")
    p.add_argument("--id", type=int, help="Identifiant du constat (pour set)")
    p.add_argument("-S", "--severity", choices=SEVERITIES, help="Sévérité")
    p.add_argument("--cvss", type=float, help="Score CVSS v3.1")
    p.add_argument("--cve", help="CVE associée")
    p.add_argument("--target", help="Cible concernée")
    p.add_argument("--cause", help="Cause technique")
    p.add_argument("--consequence", help="Conséquence en cas d'exploitation")
    p.add_argument("--fix", help="Correction recommandée")
    p.add_argument("--evidence", help="Preuve (extrait, requête, réponse…)")
    p.add_argument("--status", choices=FINDING_STATUSES, help="Nouveau statut (pour set)")
    p.set_defaults(func=cmd_finding)

    p = sub.add_parser("report", help="Générer le rapport de mission (Markdown + HTML)")
    p.add_argument("-o", "--output", help="Répertoire de sortie (défaut : ./msa-report)")
    p.add_argument("--open", action="store_true", help="Ouvrir le HTML dans le navigateur")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("tools", help="Inventaire des outils pentest installés + commandes d'installation")
    p.add_argument("--installed-only", action="store_true", help="Ne pas lister les commandes d'installation")
    p.set_defaults(func=cmd_tools)

    p = sub.add_parser("cheat", help="Cheat-sheet pentest intégrée (recherche plein texte)")
    p.add_argument("query", nargs="?", help="Mot-clé (ex. : subdomain, sqli, nmap, privesc)")
    p.add_argument("-c", "--category", choices=cheats.categories(), help="Filtrer par catégorie")
    p.add_argument("--list-cats", action="store_true", help="Lister les catégories")
    p.set_defaults(func=cmd_cheat)

    p = sub.add_parser("run", help="Exécuter un outil APRÈS vérification du périmètre "
                                    "(substitue {cible} dans la commande)")
    p.add_argument("target", help="Cible à tester (doit être dans le périmètre)")
    p.add_argument("command", nargs=argparse.REMAINDER, help="Commande à exécuter, ex. -- nmap -sV {cible}")
    p.set_defaults(func=cmd_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    if getattr(args, "cmd", None) == "run":
        args.command = [c for c in (args.command or []) if c != "--"] or []
        if not args.command:
            print(_c("Aucune commande fournie. Exemple : msa run www.exemple.com -- nmap -sV {cible}", RED))
            return 1
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(_c(str(exc), RED))
        return 1
    except KeyboardInterrupt:
        print("\nInterrompu.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
