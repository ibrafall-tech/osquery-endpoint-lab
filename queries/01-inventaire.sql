-- osquery : inventaire d'un poste Windows
-- A lancer dans osqueryi (PowerShell administrateur).
-- Les dot-commands (.tables, .schema) se tapent seules, sans commentaire sur la meme ligne.

-- Version d'osquery et du systeme
SELECT version FROM osquery_info;
SELECT * FROM os_version;

-- Logiciels installes
SELECT name, version FROM programs ORDER BY name LIMIT 20;

-- Processus les plus gourmands en memoire (le chemin dit d'ou tourne le binaire)
SELECT pid, name, path, resident_size FROM processes ORDER BY resident_size DESC LIMIT 10;

-- Comptes, sessions et groupes privilegies
SELECT username, uid, gid, description, directory FROM users;
SELECT user, host, time FROM logged_in_users;
SELECT u.username, g.groupname
FROM user_groups ug
JOIN users u USING (uid)
JOIN groups g USING (gid)
WHERE g.groupname IN ('Administrateurs', 'Opérateurs de sauvegarde',
                      'Utilisateurs du Bureau à distance', 'Utilisateurs avec pouvoir');
