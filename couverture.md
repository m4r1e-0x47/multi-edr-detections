# Couverture de détection — technique × EDR

Mise à jour : 2026-12-06

| Technique | Falcon | Cortex XDR | HarfangLab | WithSecure | GravityZone | Règle custom | Fiche |
|---|---|---|---|---|---|---|---|
| T1204.004 ClickFix (Win+R) | ✅ bloqué au lancement (var. PowerShell) | ✅ alerte « ClickFix attempt » (var. WebDAV) | ❓ | ❓ | ❓ | 4 règles Sigma | [fiche](fiches/T1204.004-clickfix.md) |
| T1091 Raccourci USB + document leurre | ✅ bloqué au lancement | ❓ | ❓ | ❓ | ❓ | 1 règle Sigma | [fiche](fiches/T1091-raccourci-usb-leurre.md) |
| T1127.001 MSBuild + obfuscation + WinRM | ✅ bloqué / quarantaine | ❓ | ❓ | ❓ | ❓ | 4 règles Sigma | [fiche](fiches/T1127.001-msbuild-chaine-obfusquee.md) |
| T1218.007 MSI au nom de document | ❌ aucune alerte (cas réel) | ❓ | ❓ | ❓ | ❓ | 1 règle Sigma | [fiche](fiches/T1218.007-msi-leurre.md) |
| T1552.002 Identifiants via RemoteRegistry | ✅ processus tué | ❓ | ❓ | ❓ | ❓ | SIEM (journaux Windows) | [fiche](fiches/T1552.002-remoteregistry-identifiants.md) |

## Labo purple (Defender + Sysmon + Wazuh)

Résultats du passage 3 de la campagne 01 ([détail](lab/README.md)).

| Technique | Defender | Wazuh (natif) | Règle custom | Hayabusa (SigmaHQ) |
|---|---|---|---|---|
| T1204.004 ClickFix (Win+R, RunMRU) | ✅ bloqué | ✅ 62123 (Defender) | 🛠️ `clickfix_runmru_lolbin` (Wazuh 100100 ✅) | ✅ |
| T1218.005 Mshta | ✅ bloqué | ✅ 62123 | — | ✅ |
| T1059.001 PowerShell encodé | ❌ | ✅ 92057 | — | ✅ |
| T1105 Certutil | ✅ bloqué | ✅ 62123 | `certutil_download` | ✅ |
| T1082 Systeminfo | ❌ | ❌ | 🛠️ `systeminfo_from_interpreter` (à valider) | ✅ |
| T1547.001 Clé Run | ❌ | ✅ 92041, 92302 | — | ✅ |
| T1053.005 Schtasks | ❌ | ❌ | 🛠️ `schtasks_create` (à valider) | ✅ |
| T1562.001 Désactivation Defender | ❌ | ✅ 62154 | — | ✅ |
| T1003.001 Dump LSASS (comsvcs) | ✅ bloqué | ✅ 62123 | — | ✅ |
| T1070.001 Effacement de journal | ❌ | ✅ 63104 | — | ✅ |

Légende : ✅ détecté au lancement · ⚠️ détecté tardivement · ❌ non détecté · ❓ non testé · 🛠️ couvert par règle custom

Faux positifs connus : [faux-positifs.md](fiches/faux-positifs.md)
