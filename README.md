# SOC-AI

[![CI](https://github.com/yaro-an/soc-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/yaro-an/soc-ai/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**SOC-AI** est un mini Security Operations Center open source qui automatise le triage de premier niveau : ingestion de logs, normalisation, détection par règles Sigma, qualification MITRE ATT&CK et recommandation d'action via LLM.

Le projet est conçu pour être démontrable rapidement, sans action de remédiation automatique et avec un mode local ne nécessitant aucune clé API.

## Démonstration

Le bouton **Charger une démo** injecte des événements simulant un brute force SSH, une connexion root, une injection SQL, une attribution de privilèges Windows, un accès SAM et un scan de ports. Le moteur puis l'agent de triage les traitent automatiquement.

## Quick Start

Prérequis : Docker Engine avec le plugin Docker Compose.

```bash
git clone https://github.com/yaro-an/soc-ai.git
cd soc-ai
cp .env.example .env
docker compose up -d --build
```

Ouvrir ensuite :

- Dashboard : `http://localhost:3000`
- Documentation API : `http://localhost:8000/docs`
- Healthcheck : `http://localhost:8000/health`

Pour charger les événements de démonstration :

```bash
curl -X POST http://localhost:8000/demo/seed
```

## Architecture

```mermaid
flowchart LR
    A[Logs SSH / Web / Windows / JSON] --> B[Parser Python + Watchdog]
    B --> C[(SQLite WAL)]
    C --> D[Sigma Engine]
    D --> C
    C --> E[LLM Triage Agent]
    E --> C
    C --> F[FastAPI]
    F --> G[React + Tailwind Dashboard]

    E -. provider .-> H[Fallback local]
    E -. provider .-> I[Ollama]
    E -. provider .-> J[Claude API]
```

Cinq services sont orchestrés par Docker Compose :

| Service | Responsabilité |
|---|---|
| `parser` | Surveille `./logs`, parse les nouvelles lignes et crée des événements normalisés |
| `engine` | Évalue les événements avec les 10 règles YAML et crée les alertes |
| `llm-agent` | Produit un JSON de triage validé par Pydantic |
| `api` | Expose les alertes, statistiques, exports et endpoints de démonstration |
| `dashboard` | Interface React responsive servie par Nginx |

## Pipeline de traitement

1. Un fichier est ajouté ou modifié dans `./logs`.
2. Le parser extrait `timestamp`, `source_ip`, `user`, `action`, `source_type`, `raw_log` et `metadata`.
3. L'événement est stocké dans SQLite avec un hash anti-duplication.
4. Le moteur évalue les règles et crée une alerte dédupliquée.
5. L'agent LLM retourne un JSON strict : criticité, type d'attaque, identifiant MITRE, confiance, résumé, recommandation et risque de faux positif.
6. Le dashboard se rafraîchit automatiquement toutes les cinq secondes.

## Formats pris en charge

- OpenSSH : échecs et connexions réussies depuis `auth.log`.
- Apache/Nginx : format combined access log.
- Windows Event Log : export XML avec `EventID` et champs `EventData`.
- JSON Lines : événements génériques et connexions réseau.

Exemple JSON Lines :

```json
{"timestamp":"2026-07-02T10:00:00Z","source_ip":"203.0.113.10","action":"connection","source_type":"network","dst_port":443,"dst_ip":"10.0.0.20"}
```

## Règles de détection v1.0

| ID | Détection | Niveau | MITRE ATT&CK |
|---|---|---:|---|
| SSH-001 | 5 échecs SSH en 60 secondes | HIGH | T1110.001 |
| SSH-002 | Connexion SSH réussie du compte root | HIGH | T1078 |
| SSH-003 | Connexion SSH depuis une IP hors réseau privé | MEDIUM | T1078 |
| WEB-001 | Motif d'injection SQL dans l'URL | HIGH | T1190 |
| WEB-002 | Path traversal encodé ou non encodé | MEDIUM | T1190 |
| WEB-003 | Scanner Web identifié par User-Agent | LOW | T1595.002 |
| WIN-001 | Événement Windows 4672 | CRITICAL | T1068 |
| WIN-002 | Événement Windows 4720 | MEDIUM | T1136.001 |
| WIN-003 | Accès à `System32\\config\\SAM` | CRITICAL | T1003.002 |
| NET-001 | 20 ports distincts en 5 secondes | HIGH | T1046 |

Chaque fichier est une règle Sigma valide avec un UUID et est chargé puis validé par **pySigma**. La section d’extension `socai` conserve l’identifiant lisible (`SSH-001`, etc.) et décrit les opérations temporelles du moteur MVP.

## Fournisseurs LLM

### Mode local déterministe — par défaut

```dotenv
LLM_PROVIDER=mock
```

Ce mode fonctionne hors ligne. Il produit un triage cohérent à partir de la règle déclenchée et permet de démontrer tout le pipeline sans coût externe.

### Ollama local

```dotenv
LLM_PROVIDER=ollama
OLLAMA_URL=http://host.docker.internal:11434
OLLAMA_MODEL=llama3.2:3b
```

Le modèle doit déjà être téléchargé dans Ollama. Le code utilise une sortie structurée JSON et bascule automatiquement vers le fallback local en cas d'erreur.

### Claude API

```dotenv
LLM_PROVIDER=anthropic
ANTHROPIC_API_KEY=your-key
ANTHROPIC_MODEL=your-enabled-model
```

Le nom du modèle est volontairement configurable afin d'utiliser un modèle réellement disponible sur le compte Anthropic au moment du déploiement.

> Ne jamais envoyer de données personnelles, identifiants, tokens ou secrets à un fournisseur LLM cloud.

## API principale

| Méthode | Endpoint | Fonction |
|---|---|---|
| `GET` | `/health` | État de l'API et de SQLite |
| `GET` | `/alerts` | Liste paginée avec filtres `severity`, `status`, `search` |
| `GET` | `/alerts/{id}` | Détail complet d'une alerte |
| `PATCH` | `/alerts/{id}/status` | Passage à `acknowledged` ou `closed` |
| `GET` | `/stats?hours=24` | Compteurs par criticité |
| `GET` | `/export` | Export JSON des alertes |
| `POST` | `/events` | Ingestion manuelle d'un événement normalisé |
| `POST` | `/demo/seed` | Injection du scénario de démonstration |
| `DELETE` | `/demo/reset` | Suppression des données de démonstration |

## Exécution sans Docker

Python 3.12+ et Node.js 22 sont recommandés.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/run_pipeline_once.py --db ./socai-demo.db --logs ./logs
```

Pour développer le dashboard :

```bash
cd dashboard
npm install
npm run dev
```

## Tests et qualité

```bash
make lint
make test
make build
```

Le workflow GitHub Actions exécute :

1. `ruff check` sur le code Python ;
2. `pytest` sur les parsers, le moteur et le triage ;
3. `npm run build` pour le dashboard ;
4. `docker compose config` et `docker compose build`.

### Validation locale

La version livrée a été validée avec les résultats suivants :

```text
Python tests : 9 passed
Ruff          : all checks passed
React build   : successful
Pipeline test : 32 events -> 8 alerts -> 8 triages
```

Docker n'étant pas présent dans l'environnement de génération, les images n'y ont pas été exécutées. Les Dockerfiles et le fichier Compose sont néanmoins inclus et la CI GitHub effectuera leur construction.

## Sécurité et RGPD

- Aucun secret n'est présent dans le dépôt ; `.env` est ignoré par Git.
- SQLite est configuré en mode WAL avec délai d'attente pour les accès concurrents.
- Les logs sont dédupliqués par SHA-256.
- Les sorties LLM sont validées par Pydantic avant enregistrement.
- Toute panne du fournisseur LLM entraîne un fallback local, pas une perte d'alerte.
- Le mode démo peut être désactivé avec `DEMO_MODE=false`.
- Avant une exposition réseau, ajouter TLS, authentification, contrôle d'accès et politique de rétention.

Voir également [SECURITY.md](SECURITY.md).

## Structure du dépôt

```text
soc-ai/
├── api/                   # FastAPI
├── common/                # SQLite, configuration, logs
├── dashboard/             # React, TailwindCSS, Nginx
├── engine/                # Moteur et 10 règles YAML
├── llm_agent/             # Ollama, Anthropic, fallback
├── parser/                # SSH, Web, Windows XML, JSONL
├── tests/                 # Tests automatisés
├── scripts/               # Validation locale du pipeline
├── logs/                  # Exemples de journaux
├── docker-compose.yml
├── README.md
├── CONTRIBUTING.md
├── SECURITY.md
└── LICENSE
```

## Limites de la v1.0

- Pas d'authentification multi-utilisateur.
- Pas de connecteur SIEM natif.
- Pas de réponse automatique ou de blocage IP.
- Corrélation temporelle volontairement limitée aux règles du MVP.
- SQLite convient à une démonstration et à un petit déploiement ; PostgreSQL est recommandé pour une version multi-instance ou à fort volume.

## Roadmap

- Connecteurs Elastic, Wazuh, Microsoft Sentinel et webhooks.
- Authentification OIDC et rôles analyste/administrateur.
- PostgreSQL et file de messages pour le passage à l'échelle.
- Rapports PDF périodiques et tableau de conformité NIS2.
- Multi-tenant pour MSSP.
- Réponse automatisée avec validation humaine obligatoire.

## Licence

MIT — voir [LICENSE](LICENSE).
