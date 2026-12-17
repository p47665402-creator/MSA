# MSA — Mobile Security Assistant

**MSA** est le poste de commandement en ligne de commande des pentesters sur
**Termux et Linux** : un seul outil, **zéro dépendance** (Python pur, bibliothèque
standard uniquement), qui gère toute la mission — du premier contact jusqu'au
rapport final.

```
msa init mission-client-x
msa scope add *.client-x.com
msa target add www.client-x.com
msa run www.client-x.com -- nmap -sV --top-ports 1000 {cible}
msa note add "Port 8080 : Jenkins sans authentification" -t web
msa finding add "Jenkins exposé sans auth" --severity critical --cvss 9.8 \
    --target www.client-x.com:8080 --cause "Console d'admin publique" \
    --consequence "RCE via pipelines" --fix "Auth + VPN"
msa report
```

## Pourquoi MSA

Sur Termux, un pentester jongle entre un éditeur de notes, des captures éparpillées,
des cheat-sheets copiées-collées et une demi-douzaine d'outils. MSA unifie tout :

| Commande | Rôle |
|---|---|
| `msa init <nom>` | Crée un workspace de mission (`.msa/project.json`, portable) |
| `msa scope add/rm/list/check` | Déclare le **périmètre autorisé** (domaines, IP, CIDR) |
| `msa target add/rm/list` | Liste des cibles, avec indicateur dans/hors périmètre |
| `msa note add/rm/list` | Journal de mission horodaté, tags, recherche (`-s`, `-t`) |
| `msa finding add/set/list` | Constats de vulnérabilités : sévérité, CVSS, CVE, cause, conséquence, correction, preuve, statut |
| `msa report` | **Rapport final** prêt à livrer : Markdown + HTML dans `msa-report/` |
| `msa tools` | Inventaire des outils pentest installés + **commandes d'installation** adaptées à Termux/apt/dnf/pacman/apk |
| `msa cheat <mot>` | **Cheat-sheet intégrée** cherchable : recon, web, réseau, mots de passe, privesc… |
| `msa run <cible> -- <cmd>` | Exécute un outil **après validation du périmètre**, substitue `{cible}`, journalise la commande |

## Le garde-fou de périmètre

Scanne le mauvais hôte par erreur et c'est l'incident. `msa run` **refuse
d'exécuter quoi que ce soit** si :

- aucun périmètre n'a été déclaré (`msa scope add …`), ou
- la cible n'appartient pas au périmètre (domaine exact, `*.domaine`, IP, CIDR).

```text
$ msa run exemple-inconnu.com -- nuclei -u {cible}
REFUSÉ : exemple-inconnu.com est HORS PÉRIMÈTRE. Le garde-fou MSA bloque l'exécution.
Si cette cible est bien autorisée : msa scope add exemple-inconnu.com
```

Chaque exécution est journalisée automatiquement dans les notes de mission :
tu gardes une trace de tout ce qui a été lancé, sur quoi, et quand.

## Installation

Python 3.10+. Aucune dépendance externe.

```bash
git clone https://github.com/p47665402-creator/MSA.git
cd MSA
python -m msa status          # vérification
```

Optionnel — commande courte partout :

```bash
cp msa_sh  ~/.local/bin/msa && chmod +x ~/.local/bin/msa   # ou un alias dans .bashrc
```

## Flux de mission type

1. `msa init mission-x` — un dossier = une mission
2. `msa scope add *.client-x.com` — le périmètre **d'abord**
3. `msa tools` — ce qui est installé, et comment installer le reste sur Termux
4. `msa cheat subdomain` — la bonne commande, sans chercher
5. `msa run www.client-x.com -- nuclei -u {cible}` — scan sous garde-fou
6. `msa note add …` / `msa finding add …` — tout est consigné au fil de l'eau
7. `msa report` — le livrable final, trié par sévérité, prêt à envoyer

## Avertissement légal

MSA est destiné aux tests d'intrusion **autorisés** : ton propre périmètre, un
programme de bug bounty avec un scope explicite, un contrat. Le garde-fou de
périmètre t'aide à ne pas déborder, mais **il ne remplace pas ta responsabilité** :
scanne uniquement ce que tu as le droit de tester.

## Structure

```text
msa/
  __main__.py    Point d'entrée (python -m msa)
  cli.py         Sous-commandes et garde-fou
  storage.py     Workspace JSON portable (.msa/project.json)
  cheats.py      Cheat-sheet pentest intégrée
  toolsdb.py     Inventaire d'outils + installations Termux/Linux
  report.py      Rapport de mission Markdown + HTML
```

## Licence

[MIT](LICENSE)
