# <ID MITRE> — <Nom de la technique>

| Champ | Valeur |
|---|---|
| Technique MITRE | <T1234.001 — nom> |
| Tactique | <Execution, Persistence…> |
| Date | <AAAA-MM-JJ> |
| Auteur | Marie Gomez |
| Statut | <en cours / testé / déployé> |

## 1. Contexte

<Origine du cas : alerte client, campagne observée, threat intel. Deux ou trois phrases.>

## 2. Échantillon observé (anonymisé)

- **Chaîne de processus** : <grand-parent → parent → processus>
- **Ligne de commande** :
  ```
  <commande, URL désamorcées>
  ```
- **Indicateurs** : <domaines, hash, fichiers déposés — désamorcés>

## 3. Points caractéristiques

<Ce qui distingue l'attaque d'une activité légitime. C'est ce qui fonde la règle.>

## 4. Couverture native par EDR

Commande de test inoffensive :
```
<commande de test>
```

| EDR | Détection native | Moment | Nom / ID de la détection | Action |
|---|---|---|---|---|
| Falcon | | | | |
| Cortex XDR | | | | |
| HarfangLab | | | | |
| WithSecure | | | | |
| GravityZone | | | | |

Légende moment : *lancement* (au collage / à l'exécution), *tardif* (seulement au stade suivant), *aucun*.

## 5. Règles

| Fichier | Rôle | Fiabilité attendue |
|---|---|---|
| `rules/…` | | |

## 6. Test des faux positifs

| Périmètre | Période | Résultats | Faux positifs | Exclusions ajoutées |
|---|---|---|---|---|
| | 30 jours | | | |

## 7. Déploiement

| EDR | Client pilote | Date | Mode | Bilan à 2 semaines |
|---|---|---|---|---|
| | | | alerte seule | |

## 8. Réponse attendue de l'analyste

<Ce que fait le N1/N2 quand l'alerte sort : vérifications, escalade, actions.>

## 9. Références

- <liens vers rapports publics, règles SigmaHQ similaires>
