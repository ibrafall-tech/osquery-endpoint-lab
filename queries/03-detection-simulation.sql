-- osquery : detection des comportements simules par scripts/simulation-soc.ps1
-- Remplacer <utilisateur> par le nom du profil Windows.

-- 1. Compte local cree (non detecte par la table users sur ce poste : voir le README)
SELECT username, uid, directory FROM users WHERE username = 'support-temp';

-- 2. PowerShell masque : la ligne de commande trahit l'ecouteur
SELECT pid, name, path, cmdline FROM processes WHERE cmdline LIKE '%4444%';

-- 3. Port 4444 en ecoute
SELECT lp.pid, lp.port, lp.address, p.name
FROM listening_ports lp JOIN processes p USING (pid)
WHERE lp.port = 4444;

-- 4. Sockets ouvertes sur le port 4444
SELECT pos.pid, p.name, pos.local_port, pos.remote_address, pos.remote_port, pos.state
FROM process_open_sockets pos JOIN processes p USING (pid)
WHERE pos.local_port = 4444 OR pos.remote_port = 4444;

-- 5. Tache planifiee au nom trompeur
SELECT name, action, path, enabled FROM scheduled_tasks WHERE name LIKE '%Support%';

-- 6. Fichiers dupliques : la table file accepte filename...
SELECT filename, path, size FROM file
WHERE directory = 'C:\Users\<utilisateur>\Desktop' AND filename LIKE '%evidence%';

-- ...mais la table hash n'a pas de colonne filename : filtrer par path
SELECT sha256, COUNT(*) AS n, group_concat(path) AS fichiers
FROM hash
WHERE path IN ('C:\Users\<utilisateur>\Desktop\evidence.txt',
               'C:\Users\<utilisateur>\Desktop\evidence_copie.txt')
GROUP BY sha256 HAVING n > 1;
