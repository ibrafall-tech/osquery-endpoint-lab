# osquery : interroger un poste Windows en SQL

> Investigation de type **SOC** sur un poste Windows 11 avec **osquery 5.24.1** : inventaire, comptes, processus, ports et connexions, mécanismes de persistance, signatures et empreintes. Puis une **simulation contrôlée** de quatre comportements d'attaquant, pour vérifier ce qu'osquery détecte… et ce qu'il ne détecte pas.

Projet réalisé dans le cadre de la formation **Cybersécurité, Orange Digital Center / Sonatel Academy** (novembre 2026).

> ℹ️ Les requêtes ont tourné sur mon poste de travail. Ce dépôt ne montre que les résultats utiles à la démonstration ; les éléments propres à mes fichiers personnels ne sont pas publiés.

---

## Résultat en bref

| Point testé | Résultat |
|---|---|
| Installation et shell `osqueryi` | ✅ osquery 5.24.1, base virtuelle interrogeable en SQL |
| Inventaire (OS, logiciels, comptes, groupes) | ✅ Groupe Administrateurs limité à 2 comptes |
| Processus hors emplacement normal | ✅ Aucun processus depuis `Temp` ou `Public`, aucun nom système usurpé |
| Ports exposés reliés à leur programme | ✅ Une jointure remplace `netstat` + `tasklist` |
| Persistance (services, tâches, démarrage) | ✅ Revue complète, faux positifs écartés et justifiés |
| Simulation : PowerShell masqué, port 4444, tâche planifiée, fichiers copiés | ✅ Détectés |
| Simulation : création d'un compte local | ❌ **Non détectée** par la table `users` |

## 1. Installation et premières commandes

Paquet MSI, puis le shell interactif `osqueryi` lancé depuis PowerShell administrateur.

| Version | Tables liées aux processus |
|---|---|
| ![Version](captures/01-version-osquery.png) | ![.tables process](captures/02-tables-process.png) |

L'idée d'osquery : le système devient une base de données. Au lieu de `tasklist`, `netstat`, `wmic` ou `reg query`, une seule syntaxe, la même sous Windows, Linux et macOS.

![os_version](captures/03-os-version.png)

## 2. Comptes et groupes privilégiés

Jointure `user_groups` × `users` × `groups` : seuls `Administrateur` et le compte de travail sont membres des Administrateurs ; aucun membre dans les groupes Opérateurs de sauvegarde, Bureau à distance ou Utilisateurs avec pouvoir.

![Groupes privilégiés](captures/04-groupes-privilegies.png)

## 3. Processus

`AppData` et `Temp` sont accessibles en écriture sans droits administrateur : c'est là que l'on cherche d'abord un binaire malveillant. Un résultat n'est pas une preuve, c'est une liste courte à examiner.

![Processus depuis AppData ou Temp](captures/05-processus-appdata-temp.png)

Le contrôle d'usurpation (`svchost`, `lsass`, `csrss`, `explorer` hors de `System32`) ne remonte que deux `explorer.exe` dans `C:\Windows` : un faux positif de la requête, puisque c'est leur emplacement légitime.

## 4. Réseau : quel programme ouvre quel port ?

C'est la requête la plus parlante : elle croise `listening_ports` et `processes`.

```sql
SELECT DISTINCT p.name, l.port, p.path
FROM listening_ports l JOIN processes p USING (pid)
WHERE l.port != 0 AND l.address IN ('0.0.0.0','::')
ORDER BY l.port;
```

![Ports exposés](captures/06-ports-exposes-jointure.png)

| Port(s) | Programme | Évaluation |
|---|---|---|
| 135, 445 | RPC, SMB | Normal, à filtrer au pare-feu |
| 902, 912 | VMware | Normal |
| 8834 | Nessus | Attendu, à restreindre à l'interface locale |
| 623, 16992 | Intel AMT (LMS) | **À durcir** : gestion à distance exposée |
| 58707, 1900 | Client P2P | **À retirer** : exposition P2P et UPnP |

Connexions sortantes hors loopback : seul l'agent **Wazuh** parle au manager du labo (`192.168.100.10:1514`), ce qui confirme que la chaîne SIEM du [lab Wazuh](https://github.com/ibrafall-tech/wazuh-siem-lab) est active.

![Connexions sortantes](captures/07-connexions-sortantes.png)

## 5. Persistance, signatures et empreintes

`startup_items` remonte aussi des valeurs de registre `StartupApproved` (lignes `StartupTNoti…`) : le filtre `LIKE '%.exe'` ne garde que les vrais exécutables.

![Démarrage automatique](captures/08-demarrage-filtre-exe.png)

| Empreinte SHA-256 d'un binaire | Sortie JSON, réutilisable par un script ou un SIEM |
|---|---|
| ![hash](captures/09-hash-svchost.png) | ![JSON](captures/10-sortie-json.png) |

Une tâche planifiée Intel lançant un `.bat` par un PowerShell masqué ressemblait à un LOLBin : chemin, service associé et empreinte la rattachent au composant Intel System Usage Report. Écarter explicitement un faux positif fait partie de la qualification.

## 6. Simulation d'activité suspecte

Quatre comportements classiques, créés avec [scripts/simulation-soc.ps1](scripts/simulation-soc.ps1), puis cherchés avec [queries/03-detection-simulation.sql](queries/03-detection-simulation.sql) :

![Simulation dans PowerShell](captures/11-simulation-powershell.png)

| Simulation | Table osquery | Détecté |
|---|---|---|
| PowerShell masqué en écoute sur 4444 | `processes` (cmdline) | ✅ ligne de commande complète visible |
| Port 4444 en écoute | `listening_ports` ⨝ `processes` | ✅ |
| Socket du client | `process_open_sockets` | ✅ avec un écart à expliquer |
| Tâche `SupportTempUpdate` | `scheduled_tasks` | ✅ |
| Fichiers copiés | `file`, `hash` | ✅ même taille, même SHA-256 |
| Compte `support-temp` | `users` | ❌ aucune ligne |

![Détection de la simulation](captures/12-detection-simulation.png)

![Tâche planifiée et fichiers dupliqués](captures/13-tache-fichiers-dupliques.png)

**Ce que la simulation a appris :**

- **Le compte local n'apparaît pas** dans `users`, alors que `net user` confirme sa création. Hypothèse : la table s'appuie sur les profils existants et ignore un compte qui ne s'est jamais connecté. osquery seul ne suffit donc pas : il faut les événements Windows **4720** (création de compte) et **4732** (ajout à un groupe), collectés par Wazuh.
- **Un écart réseau** : le client visait `127.0.0.1:4444`, osquery le montre en `SYN_SENT` vers une autre adresse. Je n'ai pas de preuve pour trancher (lecture instantanée incohérente ou redirection par un pilote VPN) ; les contrôles à faire sont `Get-NetTCPConnection`, `netsh interface portproxy show all` et `route print`.
- **La table `hash` n'a pas de colonne `filename`** (erreur visible ci-dessus) : on filtre par `path` ou `directory`.

Nettoyage : `.\simulation-soc.ps1 -Nettoyage` supprime le compte, la tâche, les processus et les fichiers.

## 7. Limites d'osquery et réponses

| Limite constatée | Méthode alternative |
|---|---|
| Outil de visibilité, pas de protection | Antivirus / EDR |
| Instantané ponctuel avec `osqueryi` : activité éphémère manquée | `osqueryd` avec requêtes planifiées en mode différentiel |
| Création de compte non détectée | Événements 4720 / 4732 via Wazuh |
| Ports du PID 4 (System) non attribuables | `netstat -ano`, Sysmon événement 3 |
| Pas de réputation de fichier | VirusTotal, sandbox, YARA |
| Bruit (doublons IPv4/IPv6, `StartupTNoti`) | `DISTINCT` et filtres |

**Pour aller plus loin :** passer à `osqueryd` intégré à Wazuh (wodle osquery) et corréler avec Sysmon (événements 1 et 3) : PowerShell masqué avec connexion réseau, port inhabituel en écoute, création de tâche planifiée (4698).

---

## Contenu du dépôt

```
osquery-endpoint-lab/
├── README.md
├── captures/     13 captures d'écran
├── queries/
│   ├── 01-inventaire.sql
│   ├── 02-detection.sql
│   └── 03-detection-simulation.sql
└── scripts/
    └── simulation-soc.ps1   simulation et nettoyage (mot de passe demandé à l'exécution)
```

## Compétences mobilisées

osquery · SQL · threat hunting · réponse à incident · persistance Windows (services, tâches planifiées, clés Run) · authenticode · SHA-256 · PowerShell · Wazuh · MITRE ATT&CK

## Auteur

**Ibrahima FALL**, ingénieur réseaux et systèmes · [Portfolio](https://ibrahima-fall-portfolio.vercel.app/) · [LinkedIn](https://www.linkedin.com/in/ibrahimafall-srt)
