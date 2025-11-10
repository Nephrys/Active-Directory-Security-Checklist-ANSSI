function Check-SecureDNSUpdate {
    param (
        [string]$serverName
    )
    $zones += Get-DnsServerZone -ComputerName $server
    $securisedZones = @()
    foreach ($zone in $zones) {
        # Pour Powershell ISE parce qu'il lance en 64bits
        # dnscmdPath = "$env:windir\sysnative\dnscmd.exe"
        # $currentSetting = & $dnscmdPath $serverName /ZoneInfo $zone.ZoneName /AllowUpdate
        $currentSetting = dnscmd $serverName /ZoneInfo $zone.ZoneName /AllowUpdate
        
        $match = [regex]::Match($currentSetting, "Dword\s*:\s*(\d+)")
        if([int]$match.Groups[1].Value -eq 1) {
            Write-Host "$($zone.ZoneName) dans $serverName autorise les mises à jour non sécurisées."
        } else {
            $securisedZones += $zone.ZoneName + ","
        }
    }
    Write-Host "Zones sécurisées: $securisedZones"
    
}

function Vuln_DnsZone_Bad_Prop{
    $dnsServers = Get-ADDomainController
    foreach ($server in $dnsServers) {
        Write-Host "Server: $server"
        Check-SecureDNSUpdate -serverName $server -zoneName $zone
    }
}

[console]::OutputEncoding = [System.Text.Encoding]::UTF8
Vuln_DnsZone_Bad_Prop
