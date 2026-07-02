# Rapport de validation technique

Date : 2 juillet 2026

## Contrôles exécutés

- Installation des dépendances Python dans un environnement virtuel isolé.
- Tests unitaires des parsers SSH, Web, JSON et Windows XML.
- Tests du seuil brute force et de la détection SQL injection.
- Vérification de la présence des dix règles.
- Validation du schéma JSON de triage.
- Analyse statique avec Ruff.
- Construction de production du dashboard avec Vite.
- Exécution locale du pipeline complet sans Docker.
- Exécution simultanée de FastAPI, du moteur et du LLM-agent.
- Injection de 32 événements de démonstration.

## Résultats

| Contrôle | Résultat |
|---|---|
| Pytest | 9 tests réussis |
| Ruff | aucune erreur |
| Vite | build de production réussi |
| Healthcheck API | HTTP 200 |
| Événements démo | 32 ingérés |
| Alertes | 8 créées |
| Triages | 8 complétés |
| Règles chargées | 10 |

## Limite de la validation

Docker n'était pas installé dans l'environnement utilisé pour construire l'archive. La validation d'exécution a donc été réalisée directement avec Python et Node.js. La construction Docker reste couverte par le workflow GitHub Actions fourni.
