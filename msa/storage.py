"""Stockage du workspace MSA : un seul fichier JSON portable (.msa/project.json)."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

MSA_DIR = ".msa"
PROJECT_FILE = "project.json"

DEFAULT_DATA: dict = {
    "name": "",
    "created_at": "",
    "description": "",
    "scope": [],
    "targets": [],
    "notes": [],
    "findings": [],
    "next_id": 1,
}

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
FINDING_STATUSES = ("open", "confirmed", "fixed", "false-positive")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def workspace_root(start: str | None = None) -> str | None:
    """Remonte les dossiers depuis start (défaut : cwd) pour trouver .msa/."""
    current = os.path.abspath(start or os.getcwd())
    while True:
        if os.path.isdir(os.path.join(current, MSA_DIR)):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


class Workspace:
    """Interface unique vers les données du projet courant."""

    def __init__(self, root: str, data: dict):
        self.root = root
        self.data = data

    # ------------------------------------------------------------- création

    @classmethod
    def init(cls, name: str, description: str = "") -> "Workspace":
        root = os.getcwd()
        path = os.path.join(root, MSA_DIR, PROJECT_FILE)
        if os.path.exists(path):
            raise FileExistsError(f"Un workspace MSA existe déjà ici ({path}).")
        data = json.loads(json.dumps(DEFAULT_DATA))
        data["name"] = name
        data["description"] = description
        data["created_at"] = now_iso()
        workspace = cls(root, data)
        workspace.save()
        return workspace

    @classmethod
    def load(cls) -> "Workspace":
        root = workspace_root()
        if root is None:
            raise FileNotFoundError(
                "Aucun workspace MSA trouvé ici ni au-dessus. "
                "Lance d'abord : msa init <nom-du-projet>"
            )
        with open(os.path.join(root, MSA_DIR, PROJECT_FILE), encoding="utf-8") as fh:
            return cls(root, json.load(fh))

    def save(self) -> None:
        path = os.path.join(self.root, MSA_DIR, PROJECT_FILE)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, ensure_ascii=False, indent=2)

    # ------------------------------------------------------------- helpers

    @property
    def path(self) -> str:
        return os.path.join(self.root, MSA_DIR, PROJECT_FILE)

    def _next_id(self) -> int:
        value = self.data["next_id"]
        self.data["next_id"] = value + 1
        return value

    # ------------------------------------------------------------- scope

    def scope_add(self, pattern: str) -> bool:
        if pattern in self.data["scope"]:
            return False
        self.data["scope"].append(pattern)
        return True

    def scope_remove(self, pattern: str) -> bool:
        if pattern not in self.data["scope"]:
            return False
        self.data["scope"].remove(pattern)
        return True

    def in_scope(self, host: str) -> bool:
        """Un hôte est dans le périmètre s'il correspond à une entrée exacte,
        un domaine parent (.exemple.com), une IP exacte ou un CIDR."""
        import ipaddress

        host = host.lower().strip()
        host = host.removeprefix("http://").removeprefix("https://").split("/")[0]
        host = host.split(":")[0] if host.count(":") == 1 else host
        for pattern in self.data["scope"]:
            pattern = pattern.lower().strip()
            if pattern == host:
                return True
            if pattern.startswith("*.") and (host == pattern[2:] or host.endswith("." + pattern[2:])):
                return True
            if pattern.startswith("."):
                base = pattern.lstrip(".")
                if host == base or host.endswith("." + base):
                    return True
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network(pattern, strict=False):
                    return True
            except ValueError:
                continue
        return False

    # ------------------------------------------------------------- cibles

    def target_add(self, host: str, label: str = "") -> dict:
        for target in self.data["targets"]:
            if target["host"] == host:
                raise ValueError(f"La cible {host} existe déjà.")
        target = {"host": host, "label": label, "added_at": now_iso()}
        self.data["targets"].append(target)
        return target

    def target_remove(self, host: str) -> bool:
        before = len(self.data["targets"])
        self.data["targets"] = [t for t in self.data["targets"] if t["host"] != host]
        return len(self.data["targets"]) < before

    # ------------------------------------------------------------- notes

    def note_add(self, text: str, tags: list[str] | None = None) -> dict:
        note = {"id": self._next_id(), "text": text, "tags": tags or [], "added_at": now_iso()}
        self.data["notes"].append(note)
        return note

    def note_remove(self, note_id: int) -> bool:
        before = len(self.data["notes"])
        self.data["notes"] = [n for n in self.data["notes"] if n["id"] != note_id]
        return len(self.data["notes"]) < before

    # ------------------------------------------------------------- constats

    def finding_add(self, title: str, severity: str, target: str = "", cvss: float = 0.0,
                    cve: str = "", cause: str = "", consequence: str = "",
                    fix: str = "", evidence: str = "") -> dict:
        if severity not in SEVERITIES:
            raise ValueError(f"Sévérité invalide : {severity!r} (choix : {', '.join(SEVERITIES)})")
        finding = {
            "id": self._next_id(),
            "title": title,
            "severity": severity,
            "cvss": cvss,
            "cve": cve,
            "target": target,
            "cause": cause,
            "consequence": consequence,
            "fix": fix,
            "evidence": evidence,
            "status": "open",
            "added_at": now_iso(),
            "updated_at": now_iso(),
        }
        self.data["findings"].append(finding)
        return finding

    def finding_get(self, finding_id: int) -> dict | None:
        for finding in self.data["findings"]:
            if finding["id"] == finding_id:
                return finding
        return None

    def finding_set_status(self, finding_id: int, status: str) -> dict | None:
        finding = self.finding_get(finding_id)
        if finding is None:
            return None
        if status not in FINDING_STATUSES:
            raise ValueError(f"Statut invalide : {status!r} (choix : {', '.join(FINDING_STATUSES)})")
        finding["status"] = status
        finding["updated_at"] = now_iso()
        return finding

    def sorted_findings(self) -> list[dict]:
        return sorted(
            self.data["findings"],
            key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), -f["cvss"], f["id"]),
        )
