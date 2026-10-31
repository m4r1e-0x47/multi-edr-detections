# Chasse ClickFix — Falcon (Advanced Event Search)

ProcessRollup2 = processus exécutés. ProcessBlocked = processus bloqués au lancement.
Les deux sont nécessaires pour voir aussi les tentatives stoppées.

## Commentaire leurre lancé depuis Win+R

```
in(field=#event_simpleName, values=["ProcessRollup2","ProcessBlocked"])
| ParentBaseFileName=/^explorer\.exe$/i
| CommandLine=/#.*(verif|captcha|robot|human|humain|press\s+enter)/i
| table([@timestamp, ComputerName, UserName, CommandLine])
```

## PowerShell avec téléchargement lancé depuis Win+R

```
in(field=#event_simpleName, values=["ProcessRollup2","ProcessBlocked"])
| ParentBaseFileName=/^explorer\.exe$/i
| ImageFileName=/\\(powershell|pwsh)\.exe$/i
| CommandLine=/(DownloadString|Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod|\biwr\s|\birm\s)/i
| table([@timestamp, ComputerName, UserName, CommandLine])
```

## Domaine d'une campagne connue

Remplacer `<domaine>` par le domaine observé.

```
#event_simpleName=DnsRequest
| DomainName=/<domaine>/i
| table([@timestamp, ComputerName, DomainName])
```
