# Chasse cas réels — Cortex XDR (XQL)

Équivalents Cortex des requêtes 7 à 9 de `hunting/falcon/mssp-cas-reels.md`.

## 1. Raccourci piégé : script lancé avec un document leurre

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name = "explorer.exe" and action_process_image_name = "cmd.exe"
| filter action_process_image_command_line ~= "(?i)start\s+\S+\.(wsf|vbs|vbe|js|jse|hta|bat|cmd)\b.*&\s*start"
| fields _time, agent_hostname, action_process_image_command_line
```

## 2. Obfuscation par sous-chaînes de variables d'environnement

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_command_line ~= "(%\w+(\(x86\))?:~-?\d+(,-?\d+)?%.*){3,}"
| fields _time, agent_hostname, actor_process_image_name, action_process_image_name, action_process_image_command_line
```

## 3. MSBuild sur un projet dans un dossier inhabituel

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name = "msbuild.exe"
| filter action_process_image_command_line ~= "(?i)\\(ProgramData|Users\\Public|Temp|AppData)\\[^ ]+\.(csproj|proj|xml|targets)"
| filter actor_process_image_name not in ("devenv.exe", "Code.exe", "rider64.exe", "dotnet.exe")
| fields _time, agent_hostname, actor_process_image_name, action_process_image_command_line
```

## 4. MSI au nom de document lancé par l'utilisateur

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name = "explorer.exe" and action_process_image_name = "msiexec.exe"
| filter action_process_image_command_line ~= "(?i)\\[^\\]*\b(convocation|facture|invoice|devis|commande|paiement|payment|courrier|document|scan|contrat|avis|relance|remboursement|bon[ _-]de)\b[^\\]*\.msi"
| filter action_process_image_command_line !~= "\\[^\\]*\d+\.\d+[^\\]*\.msi"
| fields _time, agent_hostname, action_process_image_command_line
```
