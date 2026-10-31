# T1091 — Raccourci piégé avec document leurre (ver USB)

| Champ | Valeur |
|---|---|
| Technique MITRE | T1091 — Replication Through Removable Media ; T1204.002 Malicious File ; T1059.005 Visual Basic |
| Tactique | Initial Access, Execution |
| Date | 2026-10-31 |
| Auteur | Marie Gomez |
| Statut | en cours — couverture HarfangLab / WithSecure à tester |

## 1. Contexte

Trois détections Falcon le 2026-10-13 chez un client MDR (client A), sur un même poste. L'utilisateur a ouvert ce qu'il pensait être des documents personnels (rapport de stage, lettre de motivation). Falcon a bloqué l'exécution.

## 2. Échantillon observé (anonymisé)

- **Chaîne de processus** : `explorer.exe → cmd.exe`
- **Lignes de commande** :
  ```
  cmd.exe /c start BronCoder.wsf&start Rapport" "de" "stage" "<nom>" "2019.odt&exit
  cmd.exe /c start BronCoder.wsf&start lettre" "de" "motivation.odt&exit
  ```
- **Indicateurs** : script `BronCoder.wsf`
- **Détection Falcon** : « Remote Access Tools », pattern 10145, processus bloqué

## 3. Points caractéristiques

- **Un raccourci remplace chaque document** de la clé (même nom, même icône). Le double-clic lance `cmd.exe` avec l'Explorateur pour parent.
- **Deux `start` enchaînés** : le premier lance le script malveillant, le second ouvre le vrai document. L'utilisateur voit son fichier s'ouvrir et ne remarque rien.
- **Guillemets autour de chaque espace** (`"de" "stage"`) : artefact de génération automatique du raccourci par le ver.
- **Script `.wsf`** exécuté par wscript : format peu courant en usage légitime.

## 4. Couverture native par EDR

Test inoffensif, sur VM : créer un raccourci dont la cible est
```
C:\Windows\System32\cmd.exe /c start test.wsf&start test.odt&exit
```
avec `test.wsf` contenant seulement `<job><script language="VBScript">WScript.Echo "test"</script></job>` et `test.odt` un document vide, le tout sur une clé USB. Double-cliquer sur le raccourci.

| EDR | Détection native | Moment | Nom / ID de la détection | Action |
|---|---|---|---|---|
| Falcon | Oui | lancement | « Remote Access Tools », pattern 10145 | processus bloqué |
| Cortex XDR | à tester | | | |
| HarfangLab | à tester | | | |
| WithSecure | à tester | | | |
| GravityZone | à tester | | | |

## 5. Règles

| Fichier | Rôle | Fiabilité attendue |
|---|---|---|
| `rules/windows/process_creation/usb_shortcut_script_with_decoy_document.yml` | Double `start` script + document | Très haute |

Chasse : requête 7 de `hunting/falcon/mssp-cas-reels.md`, requête 1 de `hunting/cortex/cas-reels.md`.

## 6. Test des faux positifs

| Périmètre | Période | Résultats | Faux positifs | Exclusions ajoutées |
|---|---|---|---|---|
| Tenants Falcon | rétention max | 3 (même poste) | 0 | — |

## 7. Déploiement

| EDR | Client pilote | Date | Mode | Bilan à 2 semaines |
|---|---|---|---|---|
| HarfangLab | | | alerte seule | |

## 8. Réponse attendue de l'analyste

1. Identifier le support amovible et les autres postes où il a été branché (journaux de périphériques USB de l'EDR).
2. Si le script s'est exécuté : récupérer le `.wsf`, chercher persistance (tâche planifiée, clé Run) et connexions sortantes.
3. Faire nettoyer la clé : supprimer les raccourcis, rendre visibles les fichiers d'origine (souvent cachés par le ver).
4. Rappeler à l'utilisateur de vérifier l'extension des fichiers ouverts depuis une clé.

## 9. Références

- MITRE ATT&CK T1091 : https://attack.mitre.org/techniques/T1091/
