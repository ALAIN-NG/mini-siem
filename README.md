# mini-siem

Mini SIEM en Python : analyse de journaux SSH et web, règles de détection YAML liées à MITRE ATT&CK, alertes en texte ou JSON.

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Licence](https://img.shields.io/badge/licence-MIT-green)
![Statut](https://img.shields.io/badge/statut-en%20développement-orange)

> ⚠️ **Projet pédagogique** — N'analysez que vos propres journaux ou des journaux de test. Les journaux contiennent des adresses IP et des noms d'utilisateur, qui sont des données personnelles : ne les publiez jamais tels quels.

---

## Qu'est-ce qu'un SIEM ?

Un **SIEM** (*Security Information and Event Management*) rassemble les journaux de nombreuses machines, les met dans un format commun et y cherche des motifs suspects : un mot de passe tenté des dizaines de fois, une connexion réussie juste après une rafale d'échecs, un robot qui teste des centaines d'URL. Splunk, Wazuh ou Elastic Security le font à grande échelle. **mini-siem** reproduit ce mécanisme en petit, pour le comprendre de l'intérieur.

---

## Fonctionnalités

| Fonctionnalité | Statut |
| --- | --- |
| Lecture des journaux SSH (`auth.log`), formats d'horodatage classique et ISO 8601 | ✅ |
| Prise en charge de `sshd` et `sshd-session` (OpenSSH 9.8+) | ✅ |
| Lecture des journaux d'accès Apache/Nginx (format *combined*) | ✅ |
| Détection automatique du type de fichier | ✅ |
| Normalisation en événements communs (`Event`) | ✅ |
| Lecture ligne par ligne, sans charger le fichier en mémoire | ✅ |
| Fusion chronologique de plusieurs fichiers | ✅ |
| Robustesse : lignes malformées et octets invalides ignorés sans plantage | ✅ |
| Règles YAML : seuil sur fenêtre glissante, valeurs distinctes, séquences | 🚧 En cours |
| Règles fournies : brute force SSH, scan web, connexion réussie après échecs | 🚧 En cours |
| Sortie texte et JSON, export dans un fichier, résumé | ⏳ Prévu |
| Commande `mini-siem` complète | ⏳ Prévu |

Version 1.0 prévue le **18 décembre 2026**.

---

## Installation (depuis les sources)

Prérequis : Python 3.11 ou plus récent.

```bash
git clone https://github.com/ALAIN-NG/mini-siem.git
cd mini-siem
python3 -m venv .venv
source .venv/bin/activate          # Windows : .venv\Scripts\activate
pip install -e ".[dev]"
mini-siem
```

---

## Utilisation (prévue pour la v1.0)

```bash
# Analyser un journal SSH et un journal web avec les règles fournies
mini-siem samples/auth.log samples/access.log

# Sortie JSON dans un fichier
mini-siem -o json -f alertes.json samples/auth.log samples/access.log

# Ubuntu récent (journald) : extraire d'abord les logs SSH
journalctl -u ssh -o short-iso > auth.log
mini-siem auth.log
```

---

## Formats pris en charge

### SSH (`auth.log`)

```
Dec 14 10:52:01 alain-dell sshd[2381]: Failed password for root from 203.0.113.7 port 51234 ssh2
2026-12-14T10:53:12.415233+01:00 alain-dell sshd-session[2402]: Accepted password for alain from 203.0.113.7 port 51250 ssh2
```

| Message | Action normalisée |
| --- | --- |
| `Failed password\|publickey for [invalid user] <user> from <ip>` | `auth_failure` |
| `Invalid user <user> from <ip>` | `invalid_user` |
| `Accepted <méthode> for <user> from <ip>` | `auth_success` |

Le format classique n'a ni année ni fuseau horaire : mini-siem utilise l'année en cours et le fuseau de la machine.

### Web (Apache/Nginx, *combined*)

```
198.51.100.23 - - [14/Dec/2026:10:55:02 +0100] "GET /wp-login.php HTTP/1.1" 404 162 "-" "Mozilla/5.0 zgrab/0.x"
```

Les requêtes non HTTP envoyées par certains scanners (octets binaires, code 400) sont conservées, sans méthode ni chemin : elles trahissent justement un scan.

---

## Comment ça marche

```
auth.log   ──▶ parser SSH ──┐
                            ├──▶ fusion chronologique ──▶ règles ──▶ alertes
access.log ──▶ parser web ──┘        (heapq.merge)
```

1. **Lecture** (`readers.py`) : chaque fichier est lu ligne par ligne par un générateur ; son type est deviné d'après ses 50 premières lignes.
2. **Analyse** (`parsers/`) : une expression régulière par motif transforme la ligne en `Event`, ou l'ignore.
3. **Fusion** : `heapq.merge` mélange les flux de plusieurs fichiers dans l'ordre des horodatages, toujours sans tout charger.
4. **Moteur de règles** *(en cours)* : chaque règle garde un état par adresse IP et émet une alerte quand elle se déclenche.
5. **Sortie** *(prévue)* : texte ou JSON.

---

## Structure du projet

```
mini-siem/
├── src/minisiem/
│   ├── __init__.py          # version
│   ├── cli.py               # commande mini-siem
│   ├── event.py             # événement normalisé
│   ├── readers.py           # lecture, détection du type, fusion
│   └── parsers/
│       ├── ssh.py           # auth.log
│       └── web.py           # Apache/Nginx combined
├── rules/                   # règles de détection YAML
├── samples/                 # journaux d'exemple fictifs
├── tests/                   # tests pytest
└── pyproject.toml
```

---

## Tests et qualité

```bash
pytest -v                     # tests unitaires
ruff check . && ruff format . # linter et mise en forme
```

Les tests n'utilisent que des journaux fictifs, avec les adresses réservées à la documentation par la [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) (`203.0.113.0/24`, `198.51.100.0/24`).

---

## Feuille de route

- **v1.0** : lecture SSH et web, moteur de règles (seuil, séquence), 3 règles liées à MITRE ATT&CK, sorties texte et JSON, CI.
- **v1.1** : filtre de gravité, générateur de journaux avec attaques simulées.
- **Plus tard** : surveillance en temps réel (`--follow`), export des règles au format Sigma, lecture des résultats de [go-portscan](https://github.com/ALAIN-NG/go-portscan).

---

## Licence

Distribué sous licence MIT — voir [LICENSE](LICENSE).

## Auteur

**Alain Gildas NGUEUDJANG DJOMO** — étudiant en Master 2 Sécurité des Systèmes Informatiques, Université de Yaoundé I.
GitHub : [@ALAIN-NG](https://github.com/ALAIN-NG)

Projet n°2 d'un programme personnel de 12 projets de sécurité informatique.