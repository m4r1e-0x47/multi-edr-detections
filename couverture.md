# Couverture de détection — technique × EDR

Mise à jour : 2026-10-31

| Technique | Falcon | Cortex XDR | HarfangLab | WithSecure | GravityZone | Règle custom | Fiche |
|---|---|---|---|---|---|---|---|
| T1204.004 ClickFix (Win+R) | ✅ bloqué au lancement (var. PowerShell) | ✅ alerte « ClickFix attempt » (var. WebDAV) | ❓ | ❓ | ❓ | 4 règles Sigma | [fiche](fiches/T1204.004-clickfix.md) |
| T1091 Raccourci USB + document leurre | ✅ bloqué au lancement | ❓ | ❓ | ❓ | ❓ | 1 règle Sigma | [fiche](fiches/T1091-raccourci-usb-leurre.md) |
| T1127.001 MSBuild + obfuscation + WinRM | ✅ bloqué / quarantaine | ❓ | ❓ | ❓ | ❓ | 4 règles Sigma | [fiche](fiches/T1127.001-msbuild-chaine-obfusquee.md) |
| T1218.007 MSI au nom de document | ❌ aucune alerte (cas réel) | ❓ | ❓ | ❓ | ❓ | 1 règle Sigma | [fiche](fiches/T1218.007-msi-leurre.md) |
| T1552.002 Identifiants via RemoteRegistry | ✅ processus tué | ❓ | ❓ | ❓ | ❓ | SIEM (journaux Windows) | [fiche](fiches/T1552.002-remoteregistry-identifiants.md) |

Légende : ✅ détecté au lancement · ⚠️ détecté tardivement · ❌ non détecté · ❓ non testé · 🛠️ couvert par règle custom

Faux positifs connus : [faux-positifs.md](fiches/faux-positifs.md)
