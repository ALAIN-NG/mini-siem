# mini-siem

Mini SIEM en Python : analyse de journaux SSH et web, en différé ou **en temps réel**, avec des règles de détection YAML liées à MITRE ATT&CK.

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Licence](https://img.shields.io/badge/licence-MIT-green)
![CI](https://github.com/ALAIN-NG/mini-siem/actions/workflows/ci.yml/badge.svg)
![Couverture](https://img.shields.io/badge/couverture-93%25-brightgreen)
![Release](https://img.shields.io/github/v/release/ALAIN-NG/mini-siem)

> ⚠️ **Projet pédagogique** — N'analysez que vos propres journaux ou des journaux de test. Les journaux contiennent des adresses IP et des noms d'utilisateur, qui sont des données personnelles : ne les publiez jamais tels quels.

---

## Sommaire

- [Qu'est-ce qu'un SIEM ?](#quest-ce-quun-siem-)
- [Fonctionnalités](#fonctionnalités)
- [Installation](#installation)
- [Utilisation](#utilisation)
- [Détection en temps réel](#détection-en-temps-réel)
- [Règles de détection](#règles-de-détection)
- [Écrire ses propres règles](#écrire-ses-propres-règles)
- [Journaux d'exemple](#journaux-dexemple)
- [Comment ça marche](#comment-ça-marche)
- [Tests, qualité et performances](#tests-qualité-et-performances)
- [Limites connues](#limites-connues)
- [Feuille de route](#feuille-de-route)

---

## Qu'est-ce qu'un SIEM ?

Un **SIEM** (*Security Information and Event Management*) rassemble les journaux de nombreuses machines, les met dans un format commun et y cherche des motifs suspects : un mot de passe tenté des dizaines de fois, une connexion réussie juste après une rafale d'échecs, un robot qui teste des centaines d'URL. Splunk, Wazuh ou Elastic Security le font à grande échelle. **mini-siem** reproduit ce mécanisme en petit, pour le comprendre de l'intérieur.

---

## Fonctionnalités

**Lecture des journaux**
- Journaux SSH (`auth.log`), horodatages classiques et ISO 8601, `sshd` et `sshd-session` (OpenSSH 9.8+)
- Journaux d'accès Apache/Nginx au format *combined*
- Détection automatique du format, lecture ligne par ligne, fusion chronologique de plusieurs fichiers
- Fuseau horaire des journaux réglable (`--tz`), avec gestion de l'heure d'été
- Robustesse : lignes malformées, octets invalides et fins de ligne Windows gérés sans plantage

**Détection**
- 8 règles fournies, couvrant 7 techniques MITRE ATT&CK
- Règles YAML : seuil sur fenêtre glissante, valeurs distinctes, séquences d'événements
- Conditions : égalité, liste, **expression régulière**, **exclusion** (liste blanche)
- Anti-doublons : une seule alerte par rafale
- **Mode temps réel** (`--follow`) : surveillance continue, rotation des journaux suivie

**Sorties et outils**
- Texte trié par gravité, JSON, **JSON Lines** ; filtre `--min-severity` ; codes de sortie pour les scripts
- `--list-rules` (couverture MITRE) et `--check-rules` (validation d'un dossier de règles)
- Générateur de journaux d'attaque paramétrable, script de rejeu en temps réel, benchmark

**Sécurité de l'outil lui-même**
- Règles lues avec `yaml.safe_load` ; expressions régulières dangereuses (ReDoS) refusées
- Lignes de log nettoyées avant affichage (pas d'injection de séquences de terminal)

---

## Installation

Prérequis : Python 3.11 ou plus récent.

### Comme outil (recommandé)

[pipx](https://pipx.pypa.io/) installe une commande Python dans son propre environnement isolé :

```bash
pipx install git+https://github.com/ALAIN-NG/mini-siem@v1.1.0
mini-siem --version
```

Sans pipx, dans un environnement virtuel :

```bash
python3 -m venv ~/.venvs/mini-siem
~/.venvs/mini-siem/bin/pip install git+https://github.com/ALAIN-NG/mini-siem@v1.1.0
```

Le paquet construit (`.whl`) est aussi disponible dans la [dernière release](https://github.com/ALAIN-NG/mini-siem/releases/latest), avec ses empreintes SHA-256 (`sha256sum -c SHA256SUMS.txt --ignore-missing`).

Les règles fournies sont installées avec le paquet : `mini-siem` les trouve quel que soit le dossier d'où il est lancé. Sous Windows, la base des fuseaux horaires (`tzdata`) est installée automatiquement.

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
| `--tz` | fuseau de la machine | fuseau des journaux syslog : `UTC`, `+01:00`, `Africa/Douala`, `Europe/Paris`… |
| `-o`, `--output` | `text` | `text`, `json` ou `jsonl` |
| `-f`, `--file` | — | écrire le résultat dans un fichier |
| `--min-severity` | `low` | gravité minimale : `low`, `medium`, `high`, `critical` |
| `--follow` | — | surveiller les journaux en continu (Ctrl+C pour arrêter) |
| `--from-start` | — | avec `--follow` : lire d'abord le contenu existant |
| `--list-rules` | — | afficher les règles et la couverture MITRE, puis quitter |
| `--check-rules` | — | valider le dossier de règles, puis quitter |
| `--version`, `-h` | — | version, aide et exemples |

**Codes de sortie** : `0` aucune alerte · `1` au moins une alerte · `2` erreur d'arguments ou de règle · `3` fichier absent, illisible ou de format inconnu.

```bash
# Les journaux d'exemple fournis (datés du 14 décembre 2026)
mini-siem --year 2026 samples/auth.log samples/access.log

# Journaux d'un serveur réglé en UTC, seulement les alertes graves, en JSON
mini-siem --tz UTC --min-severity high -o json -f alertes.json auth.log

# Ubuntu récent (journald, sans auth.log) : lire la sortie de journalctl
journalctl -u ssh -o short-iso | mini-siem --type ssh -

# Dans une tâche automatique
mini-siem /var/log/auth.log || notify-send "mini-siem : alerte SSH"
```

### Exemple de sortie

```
$ mini-siem --year 2026 samples/auth.log samples/access.log
mini-siem 1.1.0 — 8 règles — 2 fichier(s)
[CRITICAL] R-003 Connexion SSH réussie après une série d'échecs
           src_ip=203.0.113.50  2026-12-14 14:20:00 → 14:22:05  (5 événements)  MITRE T1110, T1078
           ex. : Dec 14 14:20:00 srv-web01 sshd[59564]: Failed password for deploy from 203.0.113.50 …

[HIGH]     R-005 Connexion SSH réussie en root
           src_ip=203.0.113.99  2026-12-14 03:12:44 → 03:12:44  (1 événements)  MITRE T1078.003
           ex. : Dec 14 03:12:44 srv-web01 sshd[57157]: Accepted password for root from 203.0.113.99 …

[HIGH]     R-008 Brute force distribué sur un compte SSH
           user=admin  2026-12-14 15:30:01 → 15:36:01  (5 valeurs distinctes)  MITRE T1110.001
           ex. : Dec 14 15:30:01 srv-web01 sshd[22703]: Failed password for invalid user admin from 203.0.113.200 …

[MEDIUM]   R-006 Recherche de fichiers sensibles sur le serveur web
           src_ip=198.51.100.150  2026-12-14 16:40:05 → 16:40:05  (1 événements)  MITRE T1595.003, T1552.001
           ex. : 198.51.100.150 - - [14/Dec/2026:16:40:05 +0100] "GET /.git/config HTTP/1.1" 404 …
…
Lignes : 559 lues, 511 reconnues, 48 ignorées — Alertes : 10 (1 critical, 6 high, 3 medium)
```

Les alertes sont triées par gravité. Les messages de progression vont sur la sortie d'erreur (stderr) : les sorties JSON restent valides même redirigées vers un fichier.

---

## Détection en temps réel

Avec `--follow`, mini-siem ne s'arrête plus à la fin des fichiers : il attend les nouvelles lignes et affiche chaque alerte **dès qu'elle survient**.

```bash
mini-siem --follow /var/log/auth.log /var/log/nginx/access.log
mini-siem --follow -o jsonl /var/log/auth.log >> alertes.jsonl
```

- **Départ en fin de fichier**, comme `tail -f` ; `--from-start` lit d'abord l'historique.
- **Rotation suivie** : quand `logrotate` remplace `auth.log` par un nouveau fichier, mini-siem s'en aperçoit (changement d'inode) et le rouvre. Un fichier vidé est relu depuis le début.
- **Lignes incomplètes** : une ligne en cours d'écriture est mise de côté jusqu'à son `\n`.
- **Ctrl+C** affiche le résumé de la session et renvoie le code habituel (0 ou 1).

**JSON Lines (`-o jsonl`)** écrit une alerte par ligne, immédiatement : c'est le format attendu par les outils de collecte (Filebeat, Fluent Bit, `jq`). Avec `--follow`, `-o json` est refusé, car un document JSON unique ne peut pas être écrit tant que la surveillance n'est pas terminée.

### Démonstration

Le script `scripts/replay.py` rejoue un journal en respectant son rythme, accéléré :

```bash
# Terminal 1 : la surveillance
rm -f /tmp/live.log && touch /tmp/live.log
mini-siem --follow --type ssh --year 2026 /tmp/live.log

# Terminal 2 : une journée d'attaques rejouée en quelques secondes (×600)
python scripts/replay.py samples/auth.log /tmp/live.log --speed 600 --year 2026
```

Les alertes apparaissent dans le terminal 1 au moment où chaque attaque « se produit ». `--type ssh` est nécessaire car le fichier est vide au démarrage.

---

## Règles de détection

```
$ mini-siem --list-rules
ID     GRAVITÉ   TYPE       TITRE                                         MITRE
R-001  high      threshold  Brute force SSH                               T1110.001
R-002  medium    threshold  Scan de contenu web                           T1595.003
R-003  critical  sequence   Connexion SSH réussie après une série d'éch…  T1110, T1078
R-004  high      threshold  Brute force sur un formulaire de connexion …  T1110.001
R-005  high      threshold  Connexion SSH réussie en root                 T1078.003
R-006  medium    threshold  Recherche de fichiers sensibles sur le serv…  T1595.003, T1552.001
R-007  high      threshold  Password spraying SSH                         T1110.003
R-008  high      threshold  Brute force distribué sur un compte SSH       T1110.001

8 règles — 7 techniques MITRE ATT&CK : T1078, T1078.003, T1110, T1110.001, T1110.003, T1552.001, T1595.003
```

| ID | Déclenchement |
| --- | --- |
| R-001 | ≥ 5 échecs SSH depuis la même IP en 60 s |
| R-002 | ≥ 20 chemins **différents** en 404 depuis la même IP en 60 s |
| R-003 | ≥ 3 échecs puis une réussite depuis la même IP en 5 min |
| R-004 | ≥ 10 `POST` refusés (401/403) sur une page de connexion, même IP, 60 s |
| R-005 | 1 connexion `root` réussie, hors postes d'administration (liste blanche) |
| R-006 | 1 requête vers `/.env`, `/.git/`, `wp-config.php`, sauvegardes `.sql`/`.bak` |
| R-007 | ≥ 5 **comptes différents** essayés depuis la même IP en 5 min |
| R-008 | ≥ 5 **IP différentes** en échec sur le même compte en 10 min |

R-001, R-007 et R-008 regardent les mêmes échecs SSH sous trois angles : une IP qui insiste sur un compte, une IP qui balaie les comptes (*password spraying*), un botnet qui attaque un compte depuis de nombreuses IP. Un attaquant qui contourne l'une est rattrapé par une autre. Une même attaque peut donc déclencher plusieurs règles : c'est voulu.

---

## Écrire ses propres règles

Les règles fournies sont dans `src/minisiem/default_rules/`. Pour utiliser les vôtres, placez-les dans un dossier et passez-le avec `-r mon_dossier/`. Validez-les avec `mini-siem --check-rules -r mon_dossier/` (code 0 si tout est valide, 2 sinon) : idéal dans la CI d'un dépôt de règles.

**Seuil** — N événements (ou N valeurs distinctes) pour un même groupe dans une fenêtre glissante :

```yaml
id: R-004
title: Brute force sur un formulaire de connexion web
severity: high                 # low | medium | high | critical
mitre: [T1110.001]
type: threshold
match:                         # toutes les conditions doivent être vraies
  source: web
  method: POST                                   # égalité
  status: [401, 403]                             # l'une des valeurs
  path: { regex: '(?i)^/(wp-login\.php|login)' } # expression régulière
  src_ip: { not: [192.0.2.10] }                  # exclusion (liste blanche)
group_by: src_ip               # un compteur par adresse IP
threshold: 10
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

Champs utilisables : `source`, `host`, `action`, `src_ip`, `user`, `status`, `method`, `path`, `user_agent`.

### Expressions régulières : prudence

Le moteur d'expressions régulières de Python procède par retour arrière : un motif comme `(a+)+$` peut bloquer l'analyse pendant des minutes sur un texte choisi par l'attaquant (**ReDoS**). Dans un SIEM, ce texte vient justement de l'attaquant (chemin d'une requête, nom d'utilisateur). mini-siem applique deux protections :

- les motifs contenant un **quantificateur imbriqué** (un groupe répété qui contient lui-même `+` ou `*`) sont **refusés au chargement** ;
- le texte testé est **tronqué à 2 000 caractères**.

Écrivez des motifs simples et ancrés (`^/\.env`), et utilisez `(?i)` pour ignorer la casse.

---

## Journaux d'exemple

Le dossier `samples/` contient une journée fictive (14 décembre 2026) d'un serveur web, générée par `scripts/make_samples.py`. Huit attaques y sont cachées dans du trafic normal :

| Heure | Attaque | Source | Règles attendues |
| --- | --- | --- | --- |
| 03:12 | Connexion root nocturne | 203.0.113.99 | R-005 |
| 10:52 | 8 essais en 20 s sur 7 comptes | 203.0.113.7 | R-001, R-007 |
| 11:15 | 30 chemins sensibles testés en 25 s | 198.51.100.23 | R-002, R-006 |
| 12:05 | 15 connexions refusées sur `/wp-login.php` | 198.51.100.77 | R-004 |
| 13:00 | 6 comptes, un essai chacun | 203.0.113.80 | R-007 |
| 14:20 | 4 échecs lents puis connexion réussie | 203.0.113.50 | R-003 |
| 15:30 | 6 IP sur le compte `admin` | 203.0.113.200-205 | R-008 |
| 16:40 | Une seule requête vers `/.git/config` | 198.51.100.150 | R-006 |

Des **pièges** vérifient l'absence de faux positifs : un administrateur qui se trompe une fois de mot de passe, une connexion `root` depuis le poste d'administration (liste blanche de R-005), un lien cassé rechargé 12 fois.

```bash
python scripts/make_samples.py                                 # les 8 attaques → samples/
python scripts/make_samples.py --attacks spray,root -o /tmp/demo
python scripts/make_samples.py --attacks "" -o /tmp/calme      # aucune attaque : 0 alerte attendue
python scripts/make_samples.py --noise 50 --seed 42 -o /tmp/gros
```

Options : `--attacks` (liste séparée par des virgules), `--date`, `--seed` (mêmes fichiers à chaque exécution), `--noise` (multiplicateur du trafic normal), `-o` (dossier de sortie).

Toutes les adresses viennent des plages réservées à la documentation ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)) : aucun journal réel n'est publié.

---

## Comment ça marche

```
auth.log   ──▶ parser SSH ──┐
                            ├──▶ fusion chronologique ──▶ moteur (8 règles) ──▶ alertes
access.log ──▶ parser web ──┘     (ou arrivée en direct avec --follow)
```

1. **Lecture** (`readers.py`) : chaque fichier est lu ligne par ligne par un générateur ; son type est deviné d'après ses 50 premières lignes.
2. **Analyse** (`parsers/`) : une expression régulière par motif transforme la ligne en `Event` normalisé, ou l'ignore.
3. **Fusion** : `heapq.merge` mélange les flux de plusieurs fichiers dans l'ordre des horodatages, sans tout charger. En mode `--follow` (`follow.py`), les événements sont traités dans leur ordre d'arrivée.
4. **Moteur** (`rules.py`, `engine.py`) : chaque règle garde un état par groupe (une file `deque` des événements récents) et émet une alerte quand elle se déclenche.
5. **Sortie** (`output.py`) : texte, JSON ou JSON Lines, lignes d'origine nettoyées.

```
mini-siem/
├── src/minisiem/
│   ├── cli.py               # commande : options, codes de sortie
│   ├── event.py             # événement normalisé
│   ├── readers.py           # lecture, détection du type, fusion
│   ├── follow.py            # mode temps réel : Tail, rotation, boucle de surveillance
│   ├── parsers/             # ssh.py, web.py
│   ├── rules.py             # chargement, validation, conditions (égalité, regex, not)
│   ├── engine.py            # moteur : seuil, séquence, anti-doublons
│   ├── output.py            # texte, JSON, JSON Lines, tableau des règles
│   └── default_rules/       # R-001 à R-008, installées avec le paquet
├── samples/                 # journaux d'exemple fictifs (RFC 5737)
├── scripts/
│   ├── make_samples.py      # générateur de journaux d'attaque
│   ├── replay.py            # rejeu en temps réel (démonstration de --follow)
│   └── benchmark.py         # mesure des performances
├── tests/                   # 83 tests pytest
├── CHANGELOG.md
└── pyproject.toml
```

---

## Tests, qualité et performances

```bash
pytest -v --cov=minisiem --cov-report=term-missing
TZ=UTC pytest -q                 # comme la CI : les tests ne dépendent pas du fuseau local
ruff check . && ruff format .
python scripts/benchmark.py
```

**83 tests, 93 % de couverture.** Ils couvrent les parsers, la lecture et la fusion, la validation des règles (YAML piégé, ReDoS), chacune des 8 règles (un cas qui déclenche, des cas proches qui ne doivent pas déclencher), le fuseau horaire et l'heure d'été, le mode temps réel (lignes partielles, rotation, remise à zéro), le générateur, et un **test de bout en bout** : exactement les 10 alertes attendues sur les journaux d'exemple, et **zéro alerte** sur une journée sans attaque.

La CI GitHub Actions exécute ruff, les tests et la couverture minimale (80 %) sous **Linux (Python 3.11 et 3.13)** et **Windows**, puis lance la commande sur les journaux d'exemple.

**Performances** : environ **43 000 lignes par seconde** (100 000 lignes en 2,3 s avec les 8 règles), mesuré par `scripts/benchmark.py`.

---

## Limites connues

- **Fuseau horaire** : un journal syslog classique n'a ni année ni fuseau. Sans `--year` ni `--tz`, l'année en cours et le fuseau de la machine qui analyse sont supposés.
- **Double ligne pour un utilisateur inexistant** : pour une même tentative, `sshd` écrit `Invalid user X` **et** `Failed password for invalid user X`. Les règles ne comptent donc que `auth_failure`.
- **Faux positifs possibles** : un utilisateur légitime qui se trompe 5 fois en une minute déclenche R-001. Les seuils et les listes blanches se règlent dans les fichiers YAML.
- **R-004 et les applications qui répondent 200** : certaines applications répondent 200 même quand le mot de passe est faux ; leur brute force n'est pas détecté par R-004.
- **Expressions régulières** : seuls les 2 000 premiers caractères d'un champ sont examinés ; la détection des motifs ReDoS est une heuristique, qui n'attrape pas toutes les formes dangereuses.
- **Mode temps réel** : pas de fusion chronologique entre fichiers (ordre d'arrivée) ; la détection de rotation repose sur l'inode et n'est testée que sous Linux (Windows interdit de renommer un fichier ouvert).
- **Fichiers supposés chronologiques** en mode classique, ce qui est le cas des journaux écrits au fil de l'eau.

---

## Feuille de route

- **v1.0** ✅ : lecture SSH et web, moteur de règles, 3 règles, sorties texte et JSON, paquet installable, CI.
- **v1.1** ✅ : `--tz`, conditions `regex` et `not`, 5 nouvelles règles, `--follow`, JSON Lines, `--list-rules`, `--check-rules`, générateur paramétrable, rejeu, benchmark.
- **v1.2** : export des règles au format Sigma (règles de corrélation), lecture des résultats de [go-portscan](https://github.com/ALAIN-NG/go-portscan) comme nouvelle source.

Le détail des versions est dans [CHANGELOG.md](CHANGELOG.md).

---

## Licence

Distribué sous licence MIT — voir [LICENSE](LICENSE).

## Auteur

**Alain Gildas NGUEUDJANG DJOMO** — étudiant en Master 2 Sécurité des Systèmes Informatiques, Université de Yaoundé I.
GitHub : [@ALAIN-NG](https://github.com/ALAIN-NG)

Projet n°2 d'un programme personnel de 12 projets de sécurité informatique.