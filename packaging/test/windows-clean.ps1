# Runs windows.ps1 as a new person without admin rights, on a computer without
# Microsoft's C++ library. Called by windows.sh, as an administrator.
param([string]$At, [string]$Version)
$ErrorActionPreference = 'Stop'

$dlls = 'msvcp140', 'vcruntime140', 'vcruntime140_1' | ForEach-Object { "$env:SystemRoot\System32\$_.dll" }
$once = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid()) -AsPlainText -Force
New-LocalUser -Name sam -Password $once -AccountNeverExpires | Out-Null
Add-LocalGroupMember -SID S-1-5-32-545 -Member sam   # Users
New-Item -ItemType Directory "$At\out" | Out-Null
icacls $At /grant 'sam:(OI)(CI)RX' /q | Out-Null
icacls "$At\out" /grant 'sam:(OI)(CI)M' /q | Out-Null

# CI's computers run Windows Server, where only administrators may install
# anything (error 1625). On Windows 10 and 11 this is 0 to begin with.
$rules = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'
New-Item $rules -Force | Out-Null
Set-ItemProperty $rules DisableMSI 0 -Type DWord

$failed = 1
try {
    foreach ($d in $dlls) {
        if (Test-Path $d) {
            takeown /f $d /a | Out-Null
            icacls $d /grant '*S-1-5-32-544:F' /q | Out-Null
            Rename-Item $d "$d.away"
        }
    }
    $who = New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\sam", $once)
    $p = Start-Process powershell -Credential $who -LoadUserProfile -WorkingDirectory $At -PassThru -ArgumentList `
        "-NoProfile -ExecutionPolicy Bypass -Command `"& '$At\windows.ps1' '$At' '$Version' *> '$At\out\log.txt'; exit `$LASTEXITCODE`""
    $null = $p.Handle   # without it there is no exit code
    if (-not $p.WaitForExit(600000)) { Write-Output 'It took over ten minutes.'; taskkill /f /t /pid $p.Id }
    $failed = $p.ExitCode
}
finally {
    foreach ($d in $dlls) { if (Test-Path "$d.away") { Rename-Item "$d.away" $d } }
    if (Test-Path "$At\out\log.txt") { Get-Content "$At\out\log.txt" }
}
exit $failed
