"""Inventaire des outils pentest : détection locale + commandes d'installation Termux/Linux."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess

TOOLS: list[dict] = [
    {"name": "nmap", "role": "Scan de ports et de services", "pkg": "nmap"},
    {"name": "nuclei", "role": "Scan de vulnérabilités par templates", "pkg": "nuclei"},
    {"name": "httpx", "role": "Sonde HTTP en masse (projectdiscovery)", "pkg": "httpx"},
    {"name": "subfinder", "role": "Énumération de sous-domaines", "pkg": "subfinder"},
    {"name": "sqlmap", "role": "Exploitation des injections SQL", "pkg": "sqlmap"},
    {"name": "nikto", "role": "Scanner de serveur web", "pkg": "nikto"},
    {"name": "dirsearch", "role": "Découverte de répertoires web", "pkg": "dirsearch"},
    {"name": "ffuf", "role": "Fuzzing web rapide", "pkg": "ffuf"},
    {"name": "whatweb", "role": "Fingerprint de technologies web", "pkg": "whatweb"},
    {"name": "curl", "role": "Requêtes HTTP en ligne de commande", "pkg": "curl"},
    {"name": "jq", "role": "Traitement de JSON dans le shell", "pkg": "jq"},
    {"name": "hydra", "role": "Attaques par dictionnaire en ligne", "pkg": "hydra"},
    {"name": "john", "role": "Cassage de mots de passe", "pkg": "john"},
    {"name": "hashcat", "role": "Cassage de mots de passe (GPU/CPU)", "pkg": "hashcat"},
    {"name": "smbclient", "role": "Client SMB / partages Windows", "pkg": "smbclient"},
    {"name": "netcat", "role": "Connexions réseau brutes", "pkg": "netcat-openbsd"},
    {"name": "tcpdump", "role": "Capture de paquets", "pkg": "tcpdump"},
    {"name": "nbtscan", "role": "Scan NetBIOS réseau local", "pkg": "nbtscan"},
    {"name": "metasploit", "role": "Framework d'exploitation", "pkg": "metasploit"},
    {"name": "impacket", "role": "Boîte à outils protocoles Windows (pip)", "pkg": "impacket"},
    {"name": "testssl.sh", "role": "Audit TLS/SSL", "pkg": "testssl.sh"},
    {"name": "wafw00f", "role": "Détection de WAF", "pkg": "wafw00f"},
]

PKG_MANAGERS: dict[str, str] = {
    "termux": "pkg install -y",
    "debian": "sudo apt install -y",
    "fedora": "sudo dnf install -y",
    "arch": "sudo pacman -S --noconfirm",
    "alpine": "sudo apk add",
}


def detect_termux() -> bool:
    return "com.termux" in os.environ.get("PREFIX", "") or "com.termux" in platform.platform()


def detect_distro() -> str:
    if detect_termux():
        return "termux"
    try:
        contents = open("/etc/os-release", encoding="utf-8").read().lower()
    except OSError:
        return "debian"
    if "fedora" in contents or "rhel" in contents:
        return "fedora"
    if "arch" in contents:
        return "arch"
    if "alpine" in contents:
        return "alpine"
    return "debian"


def tool_path(name: str) -> str | None:
    return shutil.which(name) or shutil.which(name.replace("-", ""))


def inventory() -> list[dict]:
    rows = []
    for tool in TOOLS:
        path = tool_path(tool["name"])
        version = ""
        if path:
            try:
                proc = subprocess.run(
                    [path, "--version"], capture_output=True, text=True, timeout=6,
                )
                version = (proc.stdout or proc.stderr).strip().splitlines()[0][:60]
            except (subprocess.SubprocessError, OSError):
                version = ""
        rows.append({**tool, "installed": bool(path), "path": path or "", "version": version})
    return rows


def install_command(tool_name: str) -> str:
    manager = PKG_MANAGERS[detect_distro()]
    for tool in TOOLS:
        if tool["name"] == tool_name:
            return f"{manager} {tool['pkg']}"
    return f"# {tool_name} : voir la documentation officielle du projet"
