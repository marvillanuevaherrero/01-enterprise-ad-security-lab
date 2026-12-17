# Requires RSAT ActiveDirectory; read-only. Run from an authorized domain workstation.
param([Parameter(Mandatory=$true)][string]$OutputPath)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$domain = Get-ADDomain
$policy = Get-ADDefaultDomainPasswordPolicy
$privileged = @{}
# Built-in Administrators plus Domain Admins, Enterprise Admins (if present).
$sids = @('S-1-5-32-544', "$($domain.DomainSID)-512", "$($domain.DomainSID)-519")
foreach ($sid in $sids) {
    $group = Get-ADGroup -Filter "SID -eq '$sid'"
    if ($group) {
        Get-ADGroupMember -Identity $group -Recursive | Where-Object objectClass -eq 'user' |
            ForEach-Object { $privileged[$_.DistinguishedName] = $true }
    }
}
$users = @(Get-ADUser -Filter * -Properties PasswordNeverExpires,LastLogonDate | ForEach-Object {
    [ordered]@{
        name = $_.SamAccountName
        enabled = [bool]$_.Enabled
        privileged = [bool]$privileged[$_.DistinguishedName]
        password_never_expires = [bool]$_.PasswordNeverExpires
        last_logon = $(if ($_.LastLogonDate) { $_.LastLogonDate.ToString('yyyy-MM-dd') } else { $null })
    }
})
$computers = @(Get-ADComputer -Filter * -Properties OperatingSystem | ForEach-Object {
    [ordered]@{name=$_.Name;enabled=[bool]$_.Enabled;os=$_.OperatingSystem}
})
$snapshot = [ordered]@{
    domain=$domain.DNSRoot
    policy=[ordered]@{
        min_password_length=$policy.MinPasswordLength
        lockout_threshold=$policy.LockoutThreshold
        reversible_encryption=[bool]$policy.ReversibleEncryptionEnabled
    }
    users=$users;computers=$computers
}
# UTF-8 without BOM works with the Python assessment parser.
$json = $snapshot | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText([IO.Path]::GetFullPath($OutputPath), $json, [Text.UTF8Encoding]::new($false))
