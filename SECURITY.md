# Politique de sécurité

## Signaler une vulnérabilité

N'ouvrez pas d'issue publique pour une vulnérabilité exploitable. Utilisez la fonctionnalité **Private vulnerability reporting** de GitHub et fournissez une description, un scénario de reproduction et l'impact estimé.

## Déploiement sûr

- Conservez `.env` hors du dépôt et faites tourner les secrets régulièrement.
- Placez le dashboard derrière un reverse proxy TLS et une authentification avant toute exposition Internet.
- N'envoyez pas de données personnelles ou de secrets vers un LLM cloud.
- Préférez `LLM_PROVIDER=ollama` pour un traitement local des journaux sensibles.
- Limitez la rétention SQLite à la durée strictement nécessaire, recommandée à 90 jours maximum.
- Montez le répertoire de logs en lecture seule lorsque l'environnement le permet.
- Sauvegardez et chiffrez le volume `socai-data`.

## Limites v1.0

La version 1.0 assiste le triage mais ne remplace pas la validation d'un analyste. Elle ne déclenche aucune action de remédiation automatique.
