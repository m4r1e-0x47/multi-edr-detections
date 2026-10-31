# Faux positifs connus

Cas légitimes rencontrés en chasse ou en détection. À consulter avant d'escalader une alerte, et à transformer en exclusion quand ils reviennent.

| Date | Technique / requête | Ce qui remonte | Pourquoi c'est légitime | Exclusion |
|---|---|---|---|---|
| 2026-10-31 | LOLBins de téléchargement (requête 3) | `rundll32 dfshim.dll,ShOpenVerbApplication https://...application` lancé par le navigateur | Applications ClickOnce métier (paie, comptabilité, santé) | `CommandLine!=/dfshim\.dll.*ShOpenVerbApplication/i` |
| 2026-10-31 | LOLBins de téléchargement (requête 3) | `wscript → msiexec /i GLPI-Agent-*.msi SERVER=...` | Déploiement de l'agent d'inventaire GLPI par GPO | `CommandLine!=/GLPI-Agent/i` |
| 2026-10-31 | LOLBins de téléchargement (requête 3) | `rundll32 url.dll,FileProtocolHandler https://...` lancé par Word ou PowerPoint | Clic sur un lien dans un document Office | `CommandLine!=/url\.dll,\s*FileProtocolHandler/i` |
| 2026-10-31 | Dump LSASS (requête 4) | `taskhostw → RdrLeakDiag.exe -p <pid> ... -watson` | Tâche planifiée Windows de diagnostic de fuite mémoire (RADAR) | parent taskhostw + `-watson` |
| 2026-10-31 | Vol d'identifiants navigateur (requête 6) | AvastUI, NortonUI, msedgewebview2, Teams | Antivirus grand public et composants WebView qui lisent leurs propres profils | liste d'images exclues |
| 2026-10-31 | ClickFix (requête 1) | `explorer → msiexec /i <installeur>.msi` | Installation par double-clic | msiexec retiré de la requête |
| 2026-10-31 | OS Credential Dumping (Falcon 10126) | `esentutl /y <base>.duckdb /vss` lancé par PowerShell d'un assistant de code IA | Copie d'une base de données verrouillée par un développeur | à exclure par chemin si récurrent |
| 2026-10-31 | OS Credential Dumping (Falcon 10126) | `KeePass.exe → WerFault.exe` | Rapport de plantage de KeePass | — |
| 2026-10-31 | OS Credential Dumping / Password Stores | Installation d'impacket via pipx par un compte admin | Outillage d'un administrateur (à confirmer avec le client) | — |
| 2026-10-31 | OS Credential Dumping (Falcon 10117) | `reg save HKLM\SECURITY\Cache` sur le tenant interne | Test interne SOC | — |
