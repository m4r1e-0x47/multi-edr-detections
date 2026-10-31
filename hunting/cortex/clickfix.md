# Chasse ClickFix — Cortex XDR (XQL)

Une fois validée sur 30 jours, la requête peut être convertie en règle BIOC.

## Commentaire leurre lancé depuis Win+R

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name = "explorer.exe"
| filter action_process_image_command_line ~= "(?i)#.*(verif|vérif|captcha|robot|human|humain|press\s+enter)"
| fields _time, agent_hostname, actor_effective_username, action_process_image_command_line
```

## PowerShell avec téléchargement lancé depuis Win+R

```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name = "explorer.exe"
| filter action_process_image_name in ("powershell.exe", "pwsh.exe")
| filter action_process_image_command_line ~= "(?i)(DownloadString|Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod|\biwr\s|\birm\s)"
| fields _time, agent_hostname, actor_effective_username, action_process_image_command_line
```
