# Changelog

Toutes les évolutions notables de mini-siem sont décrites ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et le projet respecte le [versionnage sémantique](https://semver.org/lang/fr/) : `MAJEUR.MINEUR.CORRECTIF`.

## [1.1.0] — 2026-12-18

Version compatible avec la 1.0 : toute commande et toute règle de la 1.0 fonctionne à l'identique.

### Ajouté

- **Mode temps réel `--follow`** : surveillance continue des journaux, alertes au fil de l'eau, suivi de la rotation (`logrotate`) et des fichiers vidés, lignes incomplètes mises de côté, résumé à l'arrêt (Ctrl+C). Option `--from-start` pour lire d'abord l'historique.
- **Sortie JSON Lines** (`-o jsonl`) : une alerte par ligne, écrite immédiatement.
- **Option `--tz`** : fuseau horaire des journaux syslog (`UTC`, `+01:00`, `Africa/Douala`…), avec gestion de l'heure d'été. Dépendance `tzdata` installée automatiquement sous Windows.
- **Conditions de règle** `regex` (expression régulière, compilée au chargement) et `not` (exclusion / liste blanche).
- **Protection ReDoS** : motifs à quantificateur imbriqué refusés au chargement ; texte testé tronqué à 2 000 caractères.
- **5 nouvelles règles** (8 au total, 7 techniques MITRE ATT&CK) :
  - R-004 brute force sur un formulaire de connexion web (T1110.001)
  - R-005 connexion SSH réussie en root, avec liste blanche (T1078.003)
  - R-006 recherche de fichiers sensibles : `.env`, `.git/`, sauvegardes (T1595.003, T1552.001)
  - R-007 password spraying SSH (T1110.003)
  - R-008 brute force distribué sur un compte SSH (T1110.001)
- `--list-rules` : tableau des règles et couverture MITRE ATT&CK.
- `--check-rules` : validation d'un dossier de règles sans analyser de journal.
- Générateur de journaux paramétrable (`scripts/make_samples.py`) : 8 attaques au choix, `--date`, `--seed`, `--noise`.
- `scripts/replay.py` : rejeu d'un journal en temps réel, pour démontrer `--follow`.
- `scripts/benchmark.py` : mesure des performances (≈ 43 000 lignes/s, ENF-01 respectée).

### Modifié

- Journaux d'exemple régénérés avec les 8 attaques et de nouveaux pièges anti-faux positifs (10 alertes attendues).
- Le fichier de log n'est plus obligatoire avec `--list-rules` et `--check-rules`.

### Corrigé

- Fins de ligne Windows (`\r\n`) normalisées en mode temps réel.

## [1.0.0] — 2026-12-16

Première version stable.

### Ajouté

- Lecture des journaux SSH (`auth.log`, formats classique et ISO 8601, `sshd` et `sshd-session`) et Apache/Nginx (*combined*).
- Détection automatique du format, lecture ligne par ligne, fusion chronologique de plusieurs fichiers.
- Moteur de règles YAML : seuil sur fenêtre glissante, valeurs distinctes, séquences, anti-doublons.
- 3 règles : brute force SSH (R-001), scan web (R-002), connexion réussie après échecs (R-003).
- Sorties texte (triée par gravité) et JSON, filtre `--min-severity`, codes de sortie pour les scripts.
- Règles lues avec `yaml.safe_load` ; lignes de log nettoyées avant affichage.
- Règles par défaut embarquées dans le paquet.
- Journaux d'exemple fictifs, 31 tests, CI Linux et Windows.

[1.1.0]: https://github.com/ALAIN-NG/mini-siem/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/ALAIN-NG/mini-siem/releases/tag/v1.0.0