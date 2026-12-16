# mini-siem

Mini SIEM en Python : analyse de journaux SSH et web, règles de détection YAML liées à MITRE ATT&CK, alertes en texte ou JSON.

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Licence](https://img.shields.io/badge/licence-MIT-green)
![CI](https://github.com/ALAIN-NG/mini-siem/actions/workflows/ci.yml/badge.svg)
![Couverture](https://img.shields.io/badge/couverture-97%25-brightgreen)
![Release](https://img.shields.io/github/v/release/ALAIN-NG/mini-siem)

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
| Règles YAML : seuil sur fenêtre glissante, valeurs distinctes, séquences | ✅ |
| Validation stricte des règles (messages d'erreur précis, `yaml.safe_load`) | ✅ |
| Anti-doublons : une seule alerte par rafale | ✅ |
| Règles fournies : brute force SSH, scan web, connexion réussie après échecs | ✅ |
| Sortie texte (alertes triées par gravité) et JSON, export dans un fichier | ✅ |
| Résumé : lignes lues, reconnues, ignorées, alertes par gravité | ✅ |
| Commande `mini-siem` avec codes de sortie utilisables dans un script | ✅ |
| Filtre de gravité minimale (`--min-severity`) | ✅ |
| Nettoyage des lignes affichées (protection contre l'injection de séquences de terminal) | ✅ |
| Journaux d'exemple réalistes, générés de façon reproductible | ✅ |
| Surveillance en temps réel (`--follow`) | ⏳ v1.1 |

Version actuelle : **1.0.0**.

---

## Installation

Prérequis : Python 3.11 ou plus récent.

### Comme outil (recommandé)

[pipx](https://pipx.pypa.io/) installe une commande Python dans son propre environnement isolé, sans toucher au Python du système :

```bash
pipx install git+https://github.com/ALAIN-NG/mini-siem@v1.0.0
mini-siem --version
```

Sans pipx, dans un environnement virtuel :

```bash
python3 -m venv ~/.venvs/mini-siem
~/.venvs/mini-siem/bin/pip install git+https://github.com/ALAIN-NG/mini-siem@v1.0.0
~/.venvs/mini-siem/bin/mini-siem --version
```

Le paquet construit (`.whl`) est aussi disponible dans la [dernière release](https://github.com/ALAIN-NG/mini-siem/releases/latest), avec ses empreintes SHA-256 :

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
pipx install ./mini_siem-1.0.0-py3-none-any.whl
```

Les trois règles fournies sont installées avec le paquet : `mini-siem` les trouve quel que soit le dossier d'où il est lancé.

### Pour développer

```bash
git clone https://github.com/ALAIN-NG/mini-siem.git
cd mini-siem
python3 -m venv .venv
source .venv/bin/activate          # Windows : .venv\Scripts\activate
pip install -e ".[dev]"
```

---

## Utilisation

```
mini-siem [options] fichier [fichier ...]
```

| Option | Défaut | Description |
| --- | --- | --- |
| `fichier` | *(obligatoire)* | un ou plusieurs journaux ; `-` = entrée standard |
| `-r`, `--rules` | règles fournies | dossier de règles YAML personnalisées |
| `--type` | auto | forcer le format : `ssh` ou `web` |
| `--year` | année en cours | année des horodatages syslog sans année |
| `-o`, `--output` | `text` | `text` ou `json` |
| `-f`, `--file` | — | écrire le résultat dans un fichier |
| `--min-severity` | `low` | gravité minimale affichée : `low`, `medium`, `high`, `critical` |
| `--version` | — | afficher la version |
| `-h` | — | aide et exemples |

**Codes de sortie** : `0` aucune alerte · `1` au moins une alerte · `2` erreur d'arguments ou de règle · `3` fichier absent, illisible ou de format inconnu.

Le code `1` permet d'utiliser mini-siem dans une tâche automatique :

```bash
mini-siem /var/log/auth.log || notify-send "mini-siem : alerte SSH"
```

### Exemples

```bash
# Les journaux d'exemple fournis (datés du 14 décembre 2026)
mini-siem --year 2026 samples/auth.log samples/access.log

# Seulement les alertes graves, en JSON dans un fichier
mini-siem --min-severity high -o json -f alertes.json /var/log/auth.log

# Ubuntu récent (journald, sans auth.log) : lire directement la sortie de journalctl
journalctl -u ssh -o short-iso | mini-siem --type ssh -
```

### Exemple de sortie

```
$ mini-siem --year 2026 samples/auth.log samples/access.log
mini-siem 1.0.0 — 3 règles — 2 fichier(s)
[CRITICAL] R-003 Connexion SSH réussie après une série d'échecs
           src_ip=203.0.113.50  2026-12-14 14:20:00 → 14:21:46  (5 événements)  MITRE T1110, T1078
           ex. : Dec 14 14:20:00 srv-web01 sshd[46765]: Failed password for deploy from 203.0.113.50 …

[HIGH]     R-001 Brute force SSH
           src_ip=203.0.113.7  2026-12-14 10:52:00 → 10:52:10  (5 événements)  MITRE T1110.001
           ex. : Dec 14 10:52:00 srv-web01 sshd[37962]: Failed password for root from 203.0.113.7 …

[MEDIUM]   R-002 Scan de contenu web
           src_ip=198.51.100.23  2026-12-14 11:15:00 → 11:15:14  (20 valeurs distinctes)  MITRE T1595.003
           ex. : 198.51.100.23 - - [14/Dec/2026:11:15:00 +0100] "GET /admin HTTP/1.1" 404 …

Lignes : 518 lues, 470 reconnues, 48 ignorées — Alertes : 3 (1 critical, 1 high, 1 medium)
```

Les alertes sont triées par gravité : le plus urgent apparaît en premier. Le brute force contient 8 tentatives, mais ne produit qu'**une** alerte (anti-doublons).

### Sortie JSON (`-o json`)

```json
{
  "tool": "mini-siem",
  "version": "1.0.0",
  "summary": {
    "lines_read": 518, "lines_parsed": 470, "lines_skipped": 48, "alerts": 3,
    "by_severity": { "critical": 1, "high": 1, "medium": 1 }
  },
  "alerts": [
    {
      "rule_id": "R-003",
      "title": "Connexion SSH réussie après une série d'échecs",
      "severity": "critical",
      "mitre": ["T1110", "T1078"],
      "group": { "src_ip": "203.0.113.50" },
      "first_seen": "2026-12-14T14:20:00+01:00",
      "last_seen": "2026-12-14T14:21:46+01:00",
      "count": 5,
      "unit": "événements",
      "samples": ["Dec 14 14:20:00 srv-web01 sshd[46765]: Failed password for deploy …"]
    }
  ]
}
```

Les messages de progression sont écrits sur la sortie d'erreur (stderr) : la sortie JSON reste valide même redirigée vers un fichier.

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

## Règles de détection

| ID | Règle | Type | Déclenchement | Gravité | MITRE ATT&CK |
| --- | --- | --- | --- | --- | --- |
| R-001 | Brute force SSH | seuil | ≥ 5 échecs SSH depuis la même IP en 60 s | high | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| R-002 | Scan de contenu web | seuil (distinct) | ≥ 20 chemins **différents** en 404 depuis la même IP en 60 s | medium | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| R-003 | Connexion SSH réussie après échecs | séquence | ≥ 3 échecs puis une réussite depuis la même IP en 5 min | critical | [T1110](https://attack.mitre.org/techniques/T1110/), [T1078](https://attack.mitre.org/techniques/T1078/) |

### Écrire sa propre règle

Une règle est un fichier YAML. Les règles fournies sont dans `src/minisiem/default_rules/`. Pour utiliser les vôtres, placez-les dans un dossier et passez-le avec `-r mon_dossier/`. Deux types existent.

**Seuil** — N événements (ou N valeurs distinctes) pour un même groupe dans une fenêtre glissante :

```yaml
id: R-001
title: Brute force SSH
severity: high                 # low | medium | high | critical
mitre: [T1110.001]
type: threshold
match:                         # toutes les conditions doivent être vraies
  source: ssh
  action: auth_failure         # une valeur, ou une liste : [v1, v2]
group_by: src_ip               # un compteur par adresse IP
threshold: 5
window: 60s                    # s, m ou h
# distinct: path               # optionnel : compter les valeurs différentes d'un champ
```

**Séquence** — un événement A répété au moins `min_count` fois, puis un événement B, pour un même groupe :

```yaml
id: R-003
title: Connexion SSH réussie après une série d'échecs
severity: critical
type: sequence
group_by: src_ip
first:
  match: { source: ssh, action: auth_failure }
  min_count: 3
then:
  match: { source: ssh, action: auth_success }
within: 5m
```

Champs utilisables dans `match`, `group_by` et `distinct` : `source`, `host`, `action`, `src_ip`, `user`, `status`, `method`, `path`, `user_agent`.

Une règle invalide est refusée au chargement avec un message précis, par exemple :
`rules/r001.yml : champ obligatoire manquant : threshold`.

### Sécurité du chargement

Les règles sont lues avec `yaml.safe_load`, jamais `yaml.load` : ce dernier peut construire des objets Python arbitraires et exécuter du code caché dans un fichier YAML piégé (désérialisation non sûre). Un test vérifie qu'un tel fichier est bien refusé.

---

## Journaux d'exemple

Le dossier `samples/` contient une journée fictive (14 décembre 2026) d'un serveur web, générée par `scripts/make_samples.py`. Trois attaques y sont cachées dans du trafic normal :

| Heure | Attaque | Source | Règle attendue |
| --- | --- | --- | --- |
| 10:52 | 8 tentatives de mot de passe en 20 s | 203.0.113.7 | R-001 |
| 11:15 | 30 chemins sensibles testés en 25 s (`/.env`, `/wp-login.php`…) | 198.51.100.23 | R-002 |
| 14:20 | 4 échecs lents puis connexion réussie | 203.0.113.50 | R-003 |

Deux **pièges** vérifient l'absence de faux positifs : un administrateur qui se trompe une fois de mot de passe, et un client qui recharge 12 fois une page cassée (12 erreurs 404, mais toujours le même chemin).

Le générateur utilise une graine fixe : il produit exactement les mêmes fichiers à chaque exécution.

```bash
python scripts/make_samples.py
```

Toutes les adresses viennent des plages réservées à la documentation ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)) : aucun journal réel n'est publié.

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
4. **Moteur de règles** (`rules.py`, `engine.py`) : chaque règle garde un état par adresse IP (une file `deque` des événements récents) et émet une alerte quand elle se déclenche.
5. **Sortie** (`output.py`) : alertes triées par gravité, lignes d'origine nettoyées des caractères de contrôle, texte ou JSON.

---

## Structure du projet

```
mini-siem/
├── src/minisiem/
│   ├── __init__.py          # version
│   ├── __main__.py          # python -m minisiem
│   ├── cli.py               # commande mini-siem : options, codes de sortie
│   ├── event.py             # événement normalisé
│   ├── readers.py           # lecture, détection du type, fusion
│   ├── rules.py             # chargement et validation des règles YAML
│   ├── default_rules/       # règles R-001 à R-003, installées avec le paquet
│   ├── engine.py            # moteur : seuil, séquence, anti-doublons
│   ├── output.py            # sortie texte et JSON, résumé
│   └── parsers/
│       ├── ssh.py           # auth.log
│       └── web.py           # Apache/Nginx combined
├── samples/                 # journaux d'exemple fictifs (RFC 5737)
├── scripts/make_samples.py  # générateur des journaux d'exemple
├── tests/                   # tests pytest (unitaires et bout en bout)
├── .github/workflows/ci.yml # intégration continue
└── pyproject.toml
```

---

## Tests et qualité

```bash
pytest -v --cov=minisiem --cov-report=term-missing   # 31 tests, couverture
ruff check . && ruff format .                        # linter et mise en forme
```

**31 tests, 97 % de couverture.** Ils couvrent les deux parsers (formats, lignes malformées, octets invalides), la lecture et la fusion des fichiers, la validation des règles (dont le refus d'un YAML piégé), le moteur, la sortie (dont la protection contre l'injection de séquences de terminal), les codes de sortie, et un **test de bout en bout** sur les journaux d'exemple : exactement 3 alertes, aucun faux positif.

La CI GitHub Actions exécute ruff, les tests et la couverture minimale (80 %) sous **Linux avec Python 3.11 et 3.13** et sous **Windows**, puis lance la commande sur les journaux d'exemple.

Les tests du moteur utilisent les vrais fichiers de `default_rules/` : ils vérifient à la fois le code et les seuils choisis (fenêtre qui glisse, une alerte par rafale, compteurs séparés par IP, valeurs distinctes, séquence trop lente ignorée).

Les tests n'utilisent que des journaux fictifs, avec les adresses réservées à la documentation par la [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) (`203.0.113.0/24`, `198.51.100.0/24`).

---

## Limites connues

- **Double ligne pour un utilisateur inexistant** : pour une même tentative, `sshd` écrit `Invalid user X` **et** `Failed password for invalid user X`. R-001 ne compte donc que `auth_failure`, sinon chaque tentative compterait deux fois.
- **Faux positifs possibles** : un utilisateur légitime qui se trompe 5 fois en une minute déclenche R-001. Les seuils sont modifiables dans les fichiers YAML.
- **Fichiers supposés chronologiques** : chaque journal doit être trié dans le temps, ce qui est le cas des journaux écrits au fil de l'eau.
- **Horodatages syslog classiques** : sans année ni fuseau horaire. L'année en cours (ou `--year`) et le **fuseau de la machine qui analyse** sont supposés. Analyser sur une machine réglée en UTC les journaux d'un serveur réglé à +01:00 décale les heures d'une heure. Les règles restent justes (chaque règle ne compare que des événements d'un même journal), mais les heures affichées et la fusion avec un journal web peuvent être décalées. Une option `--tz` est prévue en v1.1. Les tests fixent explicitement le fuseau, et la CI les exécute sous UTC pour le vérifier.

---

## Feuille de route

- **v1.0** ✅ : lecture SSH et web, moteur de règles (seuil, séquence), 3 règles liées à MITRE ATT&CK, sorties texte et JSON, filtre de gravité, journaux d'exemple, paquet installable, CI.
- **v1.1** : option `--tz`, générateur de journaux paramétrable (nombre et types d'attaques), règles supplémentaires.
- **Plus tard** : surveillance en temps réel (`--follow`), export des règles au format Sigma, lecture des résultats de [go-portscan](https://github.com/ALAIN-NG/go-portscan).

---

## Licence

Distribué sous licence MIT — voir [LICENSE](LICENSE).

## Auteur

**Alain Gildas NGUEUDJANG DJOMO** — étudiant en Master 2 Sécurité des Systèmes Informatiques, Université de Yaoundé I.
GitHub : [@ALAIN-NG](https://github.com/ALAIN-NG)

Projet n°2 d'un programme personnel de 12 projets de sécurité informatique.