# Chasse multi-tenants — Falcon Flight Control (console parent)

Requêtes Advanced Event Search à lancer depuis la console **parent** du MSSP. Le champ `cid` identifie le client.

**Avant de lancer :**
- Vérifier dans le sélecteur de la console que la recherche porte bien sur **tous les CID enfants**.
- Régler la période sur la rétention maximale disponible (souvent 7 à 90 jours selon l'abonnement).
- Les noms de champs viennent de la télémétrie Falcon standard. Si une requête ne renvoie rien, vérifier le nom exact du champ sur un événement réel.

**Méthode :** commencer par la requête 0 (ce que Falcon a déjà détecté = cas réels déjà triés), puis les requêtes de chasse pour trouver ce qui est passé sous le radar.

---

## 0. Vue d'ensemble — détections Falcon par technique et par client

```
ExternalApiType=Event_EppDetectionSummaryEvent
| groupBy([Technique, cid], function=count())
| sort(_count, order=desc, limit=200)
```

### 0b. Détails des détections pour les techniques ciblées

```
ExternalApiType=Event_EppDetectionSummaryEvent
| Technique=/(Copy and Paste|Credential|LSASS|OS Credential|Remote Access|Ingress Tool|Web Browser)/i
| table([@timestamp, cid, Technique, PatternId, ParentImageFileName, FileName, CommandLine, PatternDispositionDescription], limit=500)
```

---

## 1. ClickFix / FileFix — commande collée dans Win+R ou la barre d'adresse de l'Explorateur

FileFix a la même signature côté processus : parent `explorer.exe`, souvent un commentaire `#` pour masquer la commande.

```
in(field=#event_simpleName, values=["ProcessRollup2","ProcessBlocked"])
| ParentBaseFileName=/^explorer\.exe$/i
| ImageFileName=/\\(powershell|pwsh|mshta|cmd|curl|rundll32)\.exe$/i
| CommandLine=/(https?:|iex|invoke-expression|frombase64|\s-e(nc|ncodedcommand)?\s|#)/i
| groupBy([cid], function=[count(), collect([CommandLine], limit=20)])
| sort(_count, order=desc)
```

## 2. ClickFix — trace dans la clé RunMRU

Dépend de la télémétrie registre remontée par Falcon : peut ne rien renvoyer même en cas d'attaque.

```
#event_simpleName=/^(RegGenericValueUpdate|AsepValueUpdate)$/
| RegObjectName=/\\Explorer\\RunMRU/i
| RegStringValue=/(powershell|mshta|http|iex|cmd)/i
| table([@timestamp, cid, aid, RegStringValue], limit=200)
```

## 3. LOLBins de téléchargement lancés par Office, un navigateur ou un script

```
#event_simpleName=ProcessRollup2
| ImageFileName=/\\(certutil|bitsadmin|curl|mshta|regsvr32|rundll32|msiexec)\.exe$/i
| CommandLine=/(https?:\/\/|urlcache|\/transfer|\/download)/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook|onenote|msedge|chrome|firefox|wscript|cscript|mshta|explorer)\.exe$/i
// Exclusions validées sur le parc (2026-10-31) : ClickOnce, agent GLPI, liens ouverts depuis Office
| CommandLine!=/dfshim\.dll.*ShOpenVerbApplication/i
| CommandLine!=/GLPI-Agent/i
| CommandLine!=/url\.dll,\s*FileProtocolHandler/i
| groupBy([cid, ParentBaseFileName, FileName], function=[count(), collect([CommandLine], limit=10)])
| sort(_count, order=desc)
```

Pour élargir : retirer la ligne `ParentBaseFileName`.

## 4. Dump LSASS

```
in(field=#event_simpleName, values=["ProcessRollup2","ProcessBlocked"])
| CommandLine=/(comsvcs(\.dll)?.*minidump|procdump.*lsass|sekurlsa|lsass\.dmp|nanodump|rdrleakdiag)/i
// Exclusion : tâche planifiée Windows de diagnostic de fuite mémoire (RADAR), lancée par taskhostw avec -watson
| not (ParentBaseFileName=/^taskhostw\.exe$/i and CommandLine=/rdrleakdiag.*-watson/i)
| table([@timestamp, cid, aid, ParentBaseFileName, FileName, CommandLine], limit=200)
```

## 5. Outils d'accès à distance (RMM)

Le but est de repérer l'outil **inhabituel pour un client** : un AnyDesk sur 2 postes chez un client qui utilise TeamViewer partout.

```
#event_simpleName=ProcessRollup2
| ImageFileName=/\\(anydesk|screenconnect\.(clientservice|windowsclient)|teamviewer|atera\w*|rustdesk|splashtop\w*|client32|meshagent|tacticalrmm|simplehelp\w*|rutserv|rfusclient|remotepc\w*|zohoassist\w*)\.exe$/i
| groupBy([cid, FileName], function=[count(), count(field=aid, distinct=true, as=postes)])
| sort(postes, order=asc)
```

Trié par nombre de postes croissant : les outils présents sur 1 ou 2 postes seulement sont en haut.

## 6. Vol d'identifiants navigateur (suite typique d'un infostealer)

Falcon ne journalise pas toutes les lectures de fichiers : la recherche porte sur les lignes de commande et les détections.

```
#event_simpleName=ProcessRollup2
| event_platform=Win
| CommandLine=/(Login Data|Local State|logins\.json|key4\.db|Cookies.*(chrome|edge|firefox))/i
// Exclusions : navigateurs, WebView, Teams, interfaces antivirus
| ImageFileName!=/\\(chrome|msedge|msedgewebview2|firefox|brave|opera|ms-teams|AvastUI|AvastBrowser|NortonUI|wgc_renderer_host)\.exe$/i
| table([@timestamp, cid, aid, ParentBaseFileName, FileName, CommandLine], limit=200)
```

## 7. Ver USB / raccourci piégé — script lancé avec un document leurre

Un raccourci (souvent sur clé USB) lance un script puis ouvre un vrai document pour que l'utilisateur ne se doute de rien.

```
in(field=#event_simpleName, values=["ProcessRollup2","ProcessBlocked"])
| ParentBaseFileName=/^explorer\.exe$/i
| ImageFileName=/\\cmd\.exe$/i
| CommandLine=/start\s+\S+\.(wsf|vbs|vbe|js|jse|hta|bat|cmd)\b.*&\s*start/i
| groupBy([cid], function=[count(), collect([CommandLine], limit=20)])
```

## 8. Ligne de commande obfusquée par sous-chaînes de variables d'environnement

Technique du type `%ProgramFiles:~1,-20%` pour reconstruire un nom de binaire caractère par caractère.

```
in(field=#event_simpleName, values=["ProcessRollup2","ProcessBlocked"])
| CommandLine=/(%\w+(\(x86\))?:~-?\d+(,-?\d+)?%.*){3,}/
| groupBy([cid, ParentBaseFileName, FileName], function=[count(), collect([CommandLine], limit=5)])
```

## 9. MSBuild exécutant un projet hors répertoire de développement

```
in(field=#event_simpleName, values=["ProcessRollup2","ProcessBlocked"])
| ImageFileName=/\\msbuild\.exe$/i
| CommandLine=/\\(ProgramData|Users\\Public|Temp|AppData)\\[^ ]+\.(csproj|proj|xml|targets)/i
| table([@timestamp, cid, aid, ParentBaseFileName, CommandLine], limit=200)
```

## 10. ClickFix variante WebDAV et DLL déguisée lancée par rundll32

```
in(field=#event_simpleName, values=["ProcessRollup2","ProcessBlocked"])
| CommandLine=/@SSL\\/i
| CommandLine=/(rundll32|pushd|regsvr32|mshta)/i
| groupBy([cid], function=[count(), collect([CommandLine], limit=20)])
```

```
in(field=#event_simpleName, values=["ProcessRollup2","ProcessBlocked"])
| CommandLine=/rundll32(\.exe)?"?\s+"?[^,\s"]+\.\w+"?\s*,\s*#\d+/i
| CommandLine!=/\.(dll|cpl|ocx)"?\s*,\s*#\d+/i
| groupBy([cid], function=[count(), collect([CommandLine], limit=20)])
```

---

## Export anonymisé pour une fiche

À ajouter en fin de n'importe quelle requête avant d'exporter, pour ne garder que l'utile et retirer client, poste et utilisateur :

```
| select([@timestamp, ParentBaseFileName, FileName, CommandLine])
```

Désamorcer ensuite les URL et domaines (`hxxps://`, `exemple[.]com`) avant de stocker ou de partager.
