# Simulation controlee de quatre comportements d'attaquant, a detecter ensuite avec osquery
# (queries/03-detection-simulation.sql). PowerShell administrateur, poste de test uniquement.
# Tout est local (127.0.0.1) et supprime par la section "Nettoyage".

param([switch]$Nettoyage)

$bureau = Join-Path $env:USERPROFILE 'Desktop'

if (-not $Nettoyage) {
    # 1. Compte local (le mot de passe est demande, jamais ecrit dans le script)
    $mdp = Read-Host -AsSecureString 'Mot de passe du compte de test support-temp'
    New-LocalUser -Name 'support-temp' -Password $mdp -Description 'Compte de test TP osquery'

    # 2. Fichier puis copie (doublons a retrouver par le hash)
    Set-Content (Join-Path $bureau 'evidence.txt') 'TP SOC - fichier de test'
    Copy-Item (Join-Path $bureau 'evidence.txt') (Join-Path $bureau 'evidence_copie.txt')

    # 3. Ecouteur PowerShell masque sur 127.0.0.1:4444, puis un client qui s'y connecte
    Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command',
        '$l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,4444);$l.Start();$c=$l.AcceptTcpClient();Start-Sleep 1200'
    Start-Sleep 2
    Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command',
        '$c=[Net.Sockets.TcpClient]::new("127.0.0.1",4444);Start-Sleep 1200'

    # 4. Tache planifiee au nom proche d'un logiciel legitime
    schtasks /create /tn 'SupportTempUpdate' /tr 'powershell.exe -NoProfile -Command Get-Date' /sc onlogon /f

    Write-Host 'Simulation en place. Lancer les requetes osquery, puis : .\simulation-soc.ps1 -Nettoyage'
}
else {
    schtasks /delete /tn 'SupportTempUpdate' /f
    Remove-LocalUser -Name 'support-temp' -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
        Where-Object CommandLine -match '4444' |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Remove-Item (Join-Path $bureau 'evidence*.txt')
    Write-Host 'Nettoyage termine : aucun artefact de simulation ne subsiste.'
}
