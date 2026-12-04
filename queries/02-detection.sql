-- osquery : requetes de threat hunting sur un poste Windows

-- Processus lances depuis un dossier modifiable par l'utilisateur
SELECT pid, name, path FROM processes
WHERE path LIKE '%\AppData\%' OR path LIKE '%\Temp\%' OR path LIKE '%\Users\Public\%';

-- Usurpation d'un nom de processus systeme
-- (explorer.exe vit dans C:\Windows, pas dans System32 : faux positif attendu)
SELECT pid, name, path FROM processes
WHERE name IN ('svchost.exe', 'explorer.exe', 'lsass.exe', 'csrss.exe')
  AND path NOT LIKE 'C:\Windows\System32%';

-- Ports exposes sur toutes les interfaces, relies au programme qui les ouvre
-- DISTINCT : une meme ecoute apparait en IPv4 et en IPv6
SELECT DISTINCT p.name, l.port, p.path
FROM listening_ports l JOIN processes p USING (pid)
WHERE l.port != 0 AND l.address IN ('0.0.0.0', '::')
ORDER BY l.port;

-- Connexions sortantes actives
SELECT DISTINCT p.name, s.remote_address, s.remote_port
FROM process_open_sockets s JOIN processes p USING (pid)
WHERE s.remote_address NOT IN ('127.0.0.1', '::1', '0.0.0.0', '::', '')
  AND s.remote_port != 0;

-- Persistance : services, taches planifiees, demarrage
SELECT name, status, start_type, path, user_account FROM services WHERE start_type = 'AUTO_START';
SELECT name, action, path, enabled FROM scheduled_tasks WHERE enabled = 1;
SELECT DISTINCT name, path, source FROM startup_items WHERE path LIKE '%.exe';

-- Executables en cours dont la signature n'est pas valide (peut prendre quelques secondes)
SELECT p.name, p.path, a.result
FROM processes p JOIN authenticode a ON a.path = p.path
WHERE a.result != 'trusted';

-- Empreinte d'un binaire, a rechercher ensuite sur VirusTotal
SELECT path, sha256 FROM hash WHERE path = 'C:\Windows\System32\svchost.exe';
