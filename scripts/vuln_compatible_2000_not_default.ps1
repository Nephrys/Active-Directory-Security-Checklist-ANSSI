function Vuln_Compatible_2000_Not_Default {

    # Récuper les membres du groupe "Pre-Windows 2000 Compatible Access"
    $membresPreWindows = Get-ADGroupMember -Identity "Accès compatible pré-Windows 2000"

    $AnonLOGONFlag = $true

    foreach ($membre in $membresPreWindows) {
        if ($membre.Name -eq "ANONYMOUS LOGON") {
            $AnonLOGONFlag = $false
            Write-Host "ANONYMOUS LOGON est inclus dans le groupe Accès compatible pré-Windows 2000."
        }
    }

    if ($AnonLOGONFlag) {
        Write-Host "Le groupe Accès compatible pré-Windows 2000 contient uniquement les utilisateurs authentifiés."
    }
}

[console]::OutputEncoding = [System.Text.Encoding]::UTF8
Vuln_Compatible_2000_Not_Default
