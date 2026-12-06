# Traductions des règles Sigma

Les règles de référence sont dans `rules/`. Ce dossier contient leur traduction pour les outils du labo purple.

- `hayabusa/` : même règle, avec `Channel` et `EventID` Sysmon ajoutés pour Hayabusa.
- `wazuh/purple_rules.xml` : règles Wazuh, plage d'id 100100-100199.

## Pièges Wazuh connus

- Les `{{SYSMON_EIDnn}}` sont remplacés au chargement par l'id de la règle Wazuh de base de cet Event ID (61603 pour l'événement 1, 61615 pour l'événement 13 en 4.14). Le script de rendu est dans le labo.
- Wazuh double les antislashs des champs `win.eventdata.*` : `\\\\` dans la regex pcre2 pour un `\` du chemin, comme dans les règles officielles `0860-sysmon_id_13.xml`.
- Une règle fille de 61603 peut ne jamais être atteinte si une règle native capte l'événement avant elle (ex. 92032 « cmd /c » au niveau 3). Mettre aussi cette règle en parent : `<if_sid>61603, 92032</if_sid>`.
