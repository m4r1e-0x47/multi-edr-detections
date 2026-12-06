# detection-rules

Règles de détection, requêtes de chasse et fiches de couverture par technique MITRE ATT&CK, pour un parc multi-EDR (Falcon, Cortex XDR, HarfangLab, WithSecure, GravityZone).

## Structure

```
detection-rules/
├── README.md
├── couverture.md                 # tableau de couverture technique × EDR
├── templates/
│   ├── fiche-technique.md        # modèle de fiche, à copier pour chaque technique
│   └── regle-sigma.yml           # modèle de règle Sigma
├── rules/
│   └── windows/
│       ├── process_creation/     # une règle Sigma par fichier .yml
│       └── registry_set/
├── backends/                     # traductions Hayabusa et Wazuh des règles Sigma
├── lab/                          # labo purple : correspondance règle ↔ test, résultats des campagnes
├── hunting/
│   ├── falcon/                   # requêtes Advanced Event Search (LogScale)
│   └── cortex/                   # requêtes XQL
└── fiches/                       # une fiche par technique, nommée <ID MITRE>-<nom>.md
                                  # + faux-positifs.md : cas légitimes connus
```

## Process pour une nouvelle technique

1. **Partir d'un cas réel** (alerte client, threat intel). Anonymiser avant tout stockage : pas de nom de client, d'utilisateur ni de poste.
2. **Copier** `templates/fiche-technique.md` dans `fiches/` et la remplir au fur et à mesure.
3. **Tester la couverture native** de chaque EDR avec une version inoffensive de la commande, sur VM de test.
4. **Écrire la règle Sigma** uniquement si un EDR ne détecte pas, ou trop tard.
5. **Mesurer les faux positifs** : requête de chasse sur 30 jours d'historique.
6. **Déployer** en mode alerte seule chez un client pilote, après validation. Observer deux semaines.
7. **Mettre à jour** `couverture.md` et passer le `status` de la règle de `experimental` à `test`, puis `stable`.

## Conventions

- Nom de fichier : `<technique>_<variante>.yml`, en minuscules, sans espaces.
- Chaque règle a un `id` UUID unique (`python3 -c "import uuid; print(uuid.uuid4())"`).
- URL et domaines désamorcés dans les fiches : `hxxps://`, `exemple[.]com`.
- Un commit par règle ou par modification, avec un message qui dit pourquoi.

## Validation

```bash
pip install sigma-cli
sigma check rules/
```
