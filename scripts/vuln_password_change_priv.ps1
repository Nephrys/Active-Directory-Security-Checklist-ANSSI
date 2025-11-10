function Vuln_Password_Change_Priv {
    #In Days
    $maxPwdDuration = 15
    $maxPwdDate = (Get-Date).AddDays(-$maxPwdDuration)
    Write-Host $maxPwdDate
    
    $groupesAdmins = @(
        "Administrateurs",
        "Contrôleurs de domaine",
        "Administrateurs du schéma",
        "Administrateurs de l'entreprise",
        "Admins du domaine",
        "Administrateurs de clés",
        "Administrateurs de clés de l'entreprise",
        "Opérateurs de compte",
        "Opérateurs de serveur",
        "Opérateurs de sauvegarde",
        "Opérateurs d'impression"
    )


    $users = Get-ADUser -Filter {PasswordLastSet -lt $maxPwdDate} -Properties PasswordLastSet, MemberOf
    

    foreach ($user in $users) {
        foreach ($group in $groupesAdmins) {
            if ($user.MemberOf -match $group) {
                Write-Host "Comptes privilégiés avec un mot-de-passe inchangé depuis trop longtemps:  $($user.SamAccountName)"
                break
            }
        }
    }
}

[console]::OutputEncoding = [System.Text.Encoding]::UTF8
Vuln_Password_Change_Priv
