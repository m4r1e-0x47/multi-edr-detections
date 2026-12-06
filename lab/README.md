# Labo purple team

Les règles de ce repo sont rejouées dans un labo local et gratuit (dossier `lab-purple`, hors repo) :

- **victim** : Windows 11 Enterprise évaluation, Defender, Sysmon (sysmon-modular + clé RunMRU), agent Wazuh, Atomic Red Team, Hayabusa.
- **blue** : Wazuh manager, qui reçoit les journaux Sysmon, PowerShell et Defender de victim.

Chaque campagne joue une suite de tests (Atomic Red Team ou tests maison inoffensifs), puis note chaque test : bloqué par Defender, alerte Wazuh, détecté hors ligne par Sigma (Hayabusa), journalisé sans alerte, ou invisible.

`atomic-map.yml` relie chaque règle du repo au test qui doit la déclencher.

## Campagne 01 — ClickFix vers vol d'identifiants

10 tests : ClickFix (T1204.004), mshta (T1218.005), PowerShell encodé (T1059.001), certutil (T1105), systeminfo (T1082), clé Run (T1547.001), schtasks (T1053.005), désactivation Defender (T1562.001), dump LSASS via comsvcs (T1003.001), effacement de journal (T1070.001).

| Couche de défense | Passage 1 | Passage 2 | Passage 3 |
|---|---|---|---|
| Defender (bloqué) | 4/10 | 4/10 | 4/10 |
| Wazuh (alerte temps réel, niveau ≥ 5) | 1/10 | 8/10 | 8/10 |
| Règles SigmaHQ via Hayabusa (après coup) | 10/10 | 10/10 | 10/10 |
| Règle ClickFix RunMRU dans Hayabusa | ✅ | ✅ | ✅ |
| Règle ClickFix RunMRU dans Wazuh (100100) | ❌ | ❌ | ✅ |

- Passage 1 : l'agent Wazuh ne remontait pas Sysmon, PowerShell ni Defender (configuration corrigée au passage 2).
- Passage 3 : traduction Wazuh de la règle ClickFix corrigée. Wazuh double les antislashs des chemins dans les champs `eventdata`, la regex doit donc en tenir compte.
- Trous temps réel restants après le passage 3 : T1082 (`systeminfo`) et T1053.005 (`schtasks`). Règles écrites (`systeminfo_from_interpreter`, `schtasks_create`), à valider au passage 4.
