# Chasse multi-tenants — Cortex XDR (XQL)

Équivalent Cortex de `hunting/falcon/mssp-cas-reels.md`, avec les mêmes exclusions validées sur le parc.

**Avant de lancer :**
- Depuis la console MSSP si elle permet les requêtes XQL multi-tenants ; sinon, lancer dans chaque tenant client.
- Période : 7 jours en routine hebdomadaire, 30 jours pour une première chasse.
- Les noms de champs sont ceux du dataset `xdr_data` standard. Si une requête renvoie une erreur de champ, vérifier le nom exact dans le schéma (Query Builder → XQL → panneau des champs).

---

## 0. Vue d'ensemble — alertes par technique MITRE

```
dataset = alerts
| comp count() as nb by mitre_technique_id_and_name, alert_name
| sort desc nb
| limit 200
```

---

## 1. ClickFix / FileFix — commande collée dans Win+R ou la barre d'adresse

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter lowercase(actor_process_image_name) = "explorer.exe"
| filter lowercase(action_process_image_name) in ("powershell.exe", "pwsh.exe", "mshta.exe", "cmd.exe", "curl.exe", "rundll32.exe")
| filter action_process_image_command_line ~= "(?i)(https?:|iex|invoke-expression|frombase64|\s-e(nc|ncodedcommand)?\s|#)"
| comp count() as nb, values(action_process_image_command_line) as commandes by agent_hostname
| sort desc nb
```

## 2. ClickFix — trace dans la clé RunMRU

```
dataset = xdr_data
| filter event_type = ENUM.REGISTRY
| filter action_registry_key_name ~= "(?i)\\Explorer\\RunMRU"
| filter action_registry_data ~= "(?i)(powershell|mshta|http|iex|cmd)"
| fields _time, agent_hostname, action_registry_data
```

## 3. LOLBins de téléchargement lancés par Office, un navigateur ou un script

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter lowercase(action_process_image_name) in ("certutil.exe", "bitsadmin.exe", "curl.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe")
| filter action_process_image_command_line ~= "(?i)(https?://|urlcache|/transfer|/download)"
| filter lowercase(actor_process_image_name) in ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msedge.exe", "chrome.exe", "firefox.exe", "wscript.exe", "cscript.exe", "mshta.exe", "explorer.exe")
// Exclusions validées : ClickOnce, agent GLPI, liens ouverts depuis Office
| filter not (action_process_image_command_line ~= "(?i)dfshim\.dll.*ShOpenVerbApplication")
| filter not (action_process_image_command_line ~= "(?i)GLPI-Agent")
| filter not (action_process_image_command_line ~= "(?i)url\.dll,\s*FileProtocolHandler")
| comp count() as nb, values(action_process_image_command_line) as commandes by actor_process_image_name, action_process_image_name
| sort desc nb
```

## 4. Dump LSASS

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_command_line ~= "(?i)(comsvcs(\.dll)?.*minidump|procdump.*lsass|sekurlsa|lsass\.dmp|nanodump|rdrleakdiag)"
// Exclusion : tâche planifiée Windows de diagnostic mémoire (RADAR)
| filter not (lowercase(actor_process_image_name) = "taskhostw.exe" and action_process_image_command_line ~= "(?i)rdrleakdiag.*-watson")
| fields _time, agent_hostname, actor_process_image_name, action_process_image_command_line
```

## 5. Outils d'accès à distance (RMM) rares

Trié par nombre de postes croissant : en haut, les outils présents sur très peu de postes.

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name ~= "(?i)^(anydesk|screenconnect\.(clientservice|windowsclient)|teamviewer|atera\w*|rustdesk|splashtop\w*|client32|meshagent|tacticalrmm|simplehelp\w*|rutserv|rfusclient|remotepc\w*|zohoassist\w*)\.exe$"
| comp count() as nb, count_distinct(agent_id) as postes by action_process_image_name
| sort asc postes
```

## 6. Vol d'identifiants navigateur

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_command_line ~= "(?i)(Login Data|Local State|logins\.json|key4\.db|Cookies.*(chrome|edge|firefox))"
// Exclusions : navigateurs, WebView, Teams, interfaces antivirus
| filter not (lowercase(action_process_image_name) in ("chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "brave.exe", "opera.exe", "ms-teams.exe", "avastui.exe", "avastbrowser.exe", "nortonui.exe", "wgc_renderer_host.exe"))
| fields _time, agent_hostname, actor_process_image_name, action_process_image_name, action_process_image_command_line
```

## 7. Raccourci USB + document leurre

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter lowercase(actor_process_image_name) = "explorer.exe" and lowercase(action_process_image_name) = "cmd.exe"
| filter action_process_image_command_line ~= "(?i)start\s+\S+\.(wsf|vbs|vbe|js|jse|hta|bat|cmd)\b.*&\s*start"
| fields _time, agent_hostname, action_process_image_command_line
```

## 8. Obfuscation par sous-chaînes de variables d'environnement

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_command_line ~= "(%\w+(\(x86\))?:~-?\d+(,-?\d+)?%.*){3,}"
| comp count() as nb, values(action_process_image_command_line) as commandes by actor_process_image_name, action_process_image_name
```

## 9. MSBuild exécutant un projet hors dossier de développement

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter lowercase(action_process_image_name) = "msbuild.exe"
| filter action_process_image_command_line ~= "(?i)\\(ProgramData|Users\\Public|Temp|AppData)\\[^ ]+\.(csproj|proj|xml|targets)"
| filter not (lowercase(actor_process_image_name) in ("devenv.exe", "code.exe", "rider64.exe", "dotnet.exe"))
| fields _time, agent_hostname, actor_process_image_name, action_process_image_command_line
```

## 10. MSI au nom de document lancé par l'utilisateur

C'est le cas que Falcon n'a pas détecté : à surveiller en priorité.

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter lowercase(actor_process_image_name) = "explorer.exe" and lowercase(action_process_image_name) = "msiexec.exe"
| filter action_process_image_command_line ~= "(?i)\\[^\\]*\b(convocation|facture|invoice|devis|commande|paiement|payment|courrier|document|scan|contrat|avis|relance|remboursement|bon[ _-]de)\b[^\\]*\.msi"
| filter not (action_process_image_command_line ~= "\\[^\\]*\d+\.\d+[^\\]*\.msi")
| fields _time, agent_hostname, action_process_image_command_line
```

## 11. ClickFix variante WebDAV et DLL déguisée lancée par rundll32

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_command_line ~= "(?i)@SSL\\"
| filter action_process_image_command_line ~= "(?i)(rundll32|pushd|regsvr32|mshta)"
| fields _time, agent_hostname, actor_process_image_name, action_process_image_command_line
```

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_command_line ~= "(?i)rundll32(\.exe)?\"?\s+\"?[^,\s\"]+\.\w+\"?\s*,\s*#\d+"
| filter not (action_process_image_command_line ~= "(?i)\.(dll|cpl|ocx)\"?\s*,\s*#\d+")
| fields _time, agent_hostname, actor_process_image_name, action_process_image_command_line
```

---

## Export anonymisé pour une fiche

Remplacer la dernière ligne de la requête par :

```
| fields _time, actor_process_image_name, action_process_image_name, action_process_image_command_line
```

Désamorcer ensuite les URL et domaines (`hxxps://`, `exemple[.]com`) avant de stocker ou de partager.
