<#
.SYNOPSIS
    Verifica i permessi di scrittura/modifica sui file binari dei servizi Windows.
.DESCRIPTION
    Questo script analizza tutti i servizi Windows e verifica se l'utente corrente
    ha permessi FULL, WRITE o MODIFY sui file eseguibili associati.
.NOTES
    Utilizza solo comandi nativi di Windows/PowerShell.
#>

# Ottieni informazioni sull'utente corrente
$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
$currentUserName = $currentUser.Name
$currentUserSid = $currentUser.User.Value

# Ottieni i gruppi dell'utente corrente (inclusi gruppi nested)
$userGroups = $currentUser.Groups | ForEach-Object {
    try {
        $_.Translate([Security.Principal.NTAccount]).Value
    } catch {
        $_.Value  # Ritorna il SID se non riesce a tradurre
    }
}

Write-Host "=" * 80 -ForegroundColor Cyan
Write-Host "ANALISI PERMESSI BINARI SERVIZI WINDOWS" -ForegroundColor Cyan
Write-Host "=" * 80 -ForegroundColor Cyan
Write-Host ""
Write-Host "Utente corrente: $currentUserName" -ForegroundColor Yellow
Write-Host "SID: $currentUserSid" -ForegroundColor Yellow
Write-Host ""
Write-Host "Gruppi dell'utente:" -ForegroundColor Yellow
$userGroups | ForEach-Object { Write-Host "  - $_" -ForegroundColor Gray }
Write-Host ""
Write-Host "Analisi in corso..." -ForegroundColor Yellow
Write-Host ""

# Array per memorizzare i risultati vulnerabili
$vulnerableServices = @()

# Ottieni tutti i servizi tramite WMI (nativo)
$services = Get-WmiObject -Class Win32_Service -ErrorAction SilentlyContinue

foreach ($service in $services) {
    $serviceName = $service.Name
    $displayName = $service.DisplayName
    $pathName = $service.PathName
    
    if ([string]::IsNullOrWhiteSpace($pathName)) {
        continue
    }
    
    # Estrai il percorso del file eseguibile (gestisce percorsi con virgolette e parametri)
    $binaryPath = $null
    
    if ($pathName.StartsWith('"')) {
        # Percorso tra virgolette
        $endQuote = $pathName.IndexOf('"', 1)
        if ($endQuote -gt 1) {
            $binaryPath = $pathName.Substring(1, $endQuote - 1)
        }
    } else {
        # Percorso senza virgolette - prendi fino al primo spazio che precede un .exe
        # oppure fino alla fine se non ci sono spazi
        $parts = $pathName -split '\s+'
        $tempPath = ""
        foreach ($part in $parts) {
            if ($tempPath -eq "") {
                $tempPath = $part
            } else {
                $tempPath = "$tempPath $part"
            }
            if ($tempPath -match '\.exe$' -or $tempPath -match '\.sys$') {
                $binaryPath = $tempPath
                break
            }
        }
        if (-not $binaryPath) {
            $binaryPath = $parts[0]
        }
    }
    
    # Salta se il percorso non e' valido
    if ([string]::IsNullOrWhiteSpace($binaryPath)) {
        continue
    }
    
    # Espandi variabili d'ambiente
    $binaryPath = [Environment]::ExpandEnvironmentVariables($binaryPath)
    
    # Verifica se il file esiste
    if (-not (Test-Path -Path $binaryPath -PathType Leaf -ErrorAction SilentlyContinue)) {
        continue
    }
    
    try {
        # Ottieni le ACL del file
        $acl = Get-Acl -Path $binaryPath -ErrorAction Stop
        
        # Permessi che indicano capacita' di scrittura/modifica
        $writableRights = @(
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.FileSystemRights]::Modify,
            [System.Security.AccessControl.FileSystemRights]::Write,
            [System.Security.AccessControl.FileSystemRights]::WriteData,
            [System.Security.AccessControl.FileSystemRights]::AppendData,
            [System.Security.AccessControl.FileSystemRights]::ChangePermissions,
            [System.Security.AccessControl.FileSystemRights]::TakeOwnership
        )
        
        $hasWriteAccess = $false
        $matchedPermissions = @()
        
        foreach ($ace in $acl.Access) {
            # Salta le ACE di tipo Deny per ora (le considereremo dopo)
            if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
                continue
            }
            
            $identity = $ace.IdentityReference.Value
            
            # Verifica se l'ACE si applica all'utente corrente o ai suoi gruppi
            $appliesToUser = $false
            
            if ($identity -eq $currentUserName -or $identity -eq $currentUserSid) {
                $appliesToUser = $true
            } elseif ($userGroups -contains $identity) {
                $appliesToUser = $true
            } elseif ($identity -eq "Everyone" -or $identity -eq "Tutti" -or 
                      $identity -eq "BUILTIN\Users" -or $identity -eq "BUILTIN\Utenti" -or
                      $identity -eq "Authenticated Users" -or $identity -eq "Utenti autenticati" -or
                      $identity -eq "NT AUTHORITY\Authenticated Users" -or
                      $identity -eq "AUTORITA' NT\Utenti autenticati") {
                $appliesToUser = $true
            }
            
            if ($appliesToUser) {
                # Verifica se ha permessi di scrittura
                foreach ($right in $writableRights) {
                    if (($ace.FileSystemRights -band $right) -eq $right) {
                        $hasWriteAccess = $true
                        $matchedPermissions += "$identity : $($ace.FileSystemRights)"
                        break
                    }
                }
            }
        }
        
        if ($hasWriteAccess) {
            $vulnerableServices += [PSCustomObject]@{
                ServiceName = $serviceName
                DisplayName = $displayName
                BinaryPath = $binaryPath
                Permissions = ($matchedPermissions | Select-Object -Unique) -join "; "
                StartMode = $service.StartMode
                State = $service.State
                StartName = $service.StartName
            }
        }
    } catch {
        # Ignora errori di accesso alle ACL
        continue
    }
}

# Output dei risultati
Write-Host "=" * 80 -ForegroundColor Cyan
Write-Host "RISULTATI ANALISI" -ForegroundColor Cyan
Write-Host "=" * 80 -ForegroundColor Cyan
Write-Host ""

if ($vulnerableServices.Count -eq 0) {
    Write-Host "NESSUN SERVIZIO VULNERABILE TROVATO" -ForegroundColor Green
    Write-Host ""
    Write-Host "L'utente corrente non ha permessi di scrittura/modifica" -ForegroundColor Green
    Write-Host "sui file binari dei servizi analizzati." -ForegroundColor Green
} else {
    Write-Host "ATTENZIONE: TROVATI $($vulnerableServices.Count) SERVIZI CON PERMESSI DI SCRITTURA!" -ForegroundColor Red
    Write-Host ""
    
    foreach ($vuln in $vulnerableServices) {
        Write-Host "-" * 70 -ForegroundColor Yellow
        Write-Host "Servizio: $($vuln.ServiceName)" -ForegroundColor Red
        Write-Host "  Nome visualizzato: $($vuln.DisplayName)" -ForegroundColor White
        Write-Host "  Percorso binario:  $($vuln.BinaryPath)" -ForegroundColor White
        Write-Host "  Modalita' avvio:   $($vuln.StartMode)" -ForegroundColor White
        Write-Host "  Stato:             $($vuln.State)" -ForegroundColor White
        Write-Host "  Esegue come:       $($vuln.StartName)" -ForegroundColor White
        Write-Host "  Permessi trovati:  $($vuln.Permissions)" -ForegroundColor Magenta
        Write-Host ""
    }
    
    Write-Host "-" * 70 -ForegroundColor Yellow
    Write-Host ""
    Write-Host "RIEPILOGO RISCHIO:" -ForegroundColor Red
    Write-Host "Se un servizio gira come SYSTEM o come utente privilegiato," -ForegroundColor Yellow
    Write-Host "la possibilita' di modificare il binario puo' portare a" -ForegroundColor Yellow
    Write-Host "privilege escalation." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "=" * 80 -ForegroundColor Cyan
Write-Host "Analisi completata. Servizi totali analizzati: $($services.Count)" -ForegroundColor Cyan
Write-Host "Servizi con permessi di scrittura: $($vulnerableServices.Count)" -ForegroundColor Cyan
Write-Host "=" * 80 -ForegroundColor Cyan

# Esporta risultati in CSV se ci sono vulnerabilita'
if ($vulnerableServices.Count -gt 0) {
    $csvPath = ".\VulnerableServices_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
    $vulnerableServices | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
    Write-Host ""
    Write-Host "Risultati esportati in: $csvPath" -ForegroundColor Green
}

