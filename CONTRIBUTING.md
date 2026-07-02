# Contribuer à SOC-AI

1. Créez une issue décrivant le besoin ou la règle de détection.
2. Forkez le dépôt puis créez une branche `feature/<nom>` ou `fix/<nom>`.
3. Ajoutez des tests pour toute modification du parser, du moteur ou de l'API.
4. Exécutez `make lint test build` avant la pull request.
5. Ne publiez jamais de logs contenant des données personnelles, de secrets ou de clés API.

Les règles doivent conserver les champs Sigma standards et placer les paramètres spécifiques au moteur dans la section `socai`.
