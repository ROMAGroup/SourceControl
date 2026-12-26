# Installs, updates, breaks and removes SourceControl as the person who runs it
# and checks after every step that what is theirs is as it was. windows.sh
# makes the installers in $At and starts this as a new person.
param([string]$At, [string]$Version)
$ErrorActionPreference = 'Stop'
$script:bad = 0
$parts = $Version.Split('.')
$before = "$($parts[0]).$($parts[1]).$([int]$parts[2] - 1)"
$next = "$($parts[0]).$($parts[1]).$([int]$parts[2] + 1)"
$home1 = $env:USERPROFILE
$app = "$env:LOCALAPPDATA\Programs\SourceControl"
$menu = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs"
$out = "$At\out"
$env:SC_PERSON = 'sam'
Remove-Item Env:SC_HOME, Env:SC_BIN, Env:SC_VAULT_DIR, Env:SC_VAULT_KEY_FILE -ErrorAction SilentlyContinue

function Check([string]$what, [scriptblock]$that) {
    $why = ''
    try { $good = & $that } catch { $good = $false; $why = " ($_)" }
    if ($good) { "ok    $what"; return }
    "FAIL  $what$why"
    $script:bad++
    if ("$that" -match '\bMsi ') {
        "      msiexec said $($script:code)"
        $script:said -split "`r?`n" | Select-String 'error|return value 3|not permitted|polic' | Select-Object -First 12 | ForEach-Object { "      | $_" }
    }
}

# msiexec, without a window. Returns its exit code; $script:said is its log.
function Msi([string]$arguments) {
    $log = "$out\msi.log"
    Remove-Item $log -ErrorAction SilentlyContinue
    $p = Start-Process msiexec -ArgumentList "$arguments /qn /norestart /l*v `"$log`"" -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(180000)) { $p.Kill(); throw 'msiexec took over three minutes' }
    $script:said = if (Test-Path $log) { [IO.File]::ReadAllText($log) } else { '' }
    $script:code = $p.ExitCode
    $p.ExitCode
}

# A program with its output, as text. Stops it after a minute.
function Run([string]$exe, [string]$arguments, [string]$in = $home1) {
    $i = New-Object Diagnostics.ProcessStartInfo($exe, $arguments)
    $i.UseShellExecute = $false; $i.WorkingDirectory = $in; $i.CreateNoWindow = $true
    $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($i)
    $err = $p.StandardError.ReadToEndAsync(); $o = $p.StandardOutput.ReadToEndAsync()
    if (-not $p.WaitForExit(60000)) { $p.Kill(); throw "$exe $arguments took over a minute: $($o.Result) $($err.Result)" }
    $script:exit = $p.ExitCode
    $o.Result + $err.Result
}

# Every file below a folder, with its content.
function State([string]$dir, [string[]]$without = @()) {
    if (-not (Test-Path $dir)) { return }
    Get-ChildItem $dir -Recurse -Force -File | Where-Object { $without -notcontains $_.FullName.Substring($dir.Length + 1) } |
        Sort-Object FullName | ForEach-Object { "$($_.FullName) $((Get-FileHash -LiteralPath $_.FullName).Hash)" }
}

$program = @(Get-ChildItem "$At\files" -Recurse -File | ForEach-Object { $_.FullName.Substring("$At\files".Length + 1) }) +
    'bin\sctl.exe', 'terminal.cmd', 'version.txt'
$changing = 'old.dll', 'data\gone\x', 'added\file'
# All that is the person's, also what they keep in the program's folder.
function Theirs { (@('work', '.sc', 'keys') | ForEach-Object { State "$home1\$_" }) + (State $app ($program + $changing)) }
function Keeps([string]$what, [scriptblock]$that) {
    $was = @(Theirs)
    Check $what $that
    $now = @(Theirs)
    Check '   and leaves alone what is theirs' {
        $d = Compare-Object $was $now
        if ($d) { throw ($d | Out-String) }
        $was.Count -gt 4
    }
}

function Own([string]$repo, [string]$vault, [string]$key, [string]$recovery) {
    $env:SC_VAULT_DIR = $vault; $env:SC_VAULT_KEY_FILE = $key
    [IO.Directory]::CreateDirectory((Split-Path $key)) | Out-Null
    try {
        foreach ($a in "key new `"$key`"", "vault init --recovery-out `"$recovery`"", "init `"$repo`"") {
            $t = Run "$At\files\sc.exe" $a
            if ($script:exit) { throw "sc ${a}: $t" }
        }
        [IO.Directory]::CreateDirectory("$repo\design") | Out-Null
        [IO.File]::WriteAllText("$repo\.sc-visibility", "public **`nprivate design/**`n")
        [IO.File]::WriteAllText("$repo\a.txt", "hello`n")
        [IO.File]::WriteAllText("$repo\design\plan.md", "plan`n")
        $t = Run "$At\files\sc.exe" 'commit -m first' $repo
        if ($script:exit) { throw "sc commit: $t" }
        [IO.File]::AppendAllText("$repo\a.txt", "more`n")
    } finally { Remove-Item Env:SC_VAULT_DIR, Env:SC_VAULT_KEY_FILE }
}
function Opens([string]$repo, [string]$vault, [string]$key) {
    $env:SC_VAULT_DIR = $vault; $env:SC_VAULT_KEY_FILE = $key
    try { ((Run "$app\sc.exe" 'log' $repo) -match 'first') -and ((Run "$app\sc.exe" 'status' $repo) -match 'a\.txt') }
    finally { Remove-Item Env:SC_VAULT_DIR, Env:SC_VAULT_KEY_FILE }
}

function RawPath { (Get-Item HKCU:\Environment).GetValue('Path', $null, 'DoNotExpandEnvironmentNames') }
function InstalledVersion {
    if (Test-Path "$app\version.txt") { (Get-Content "$app\version.txt")[0] }
}
# What Settings lists under Installed apps. Windows keeps that of an MSI for all.
function Listed {
    foreach ($hive in 'HKCU:', 'HKLM:') {
        Get-ChildItem "$hive\Software\Microsoft\Windows\CurrentVersion\Uninstall" -ErrorAction SilentlyContinue |
            Where-Object { $_.GetValue('DisplayName') -eq 'SourceControl' } |
            ForEach-Object { [pscustomobject]@{ Version = $_.GetValue('DisplayVersion'); Remove = $_.GetValue('UninstallString') } }
    }
}
function Installed([string]$version) {
    $l = @(Listed)
    if ($l.Count -ne 1 -or $l[0].Version -ne $version) { throw "listed: $($l.Version)" }
    if ((Get-Content "$app\version.txt")[0] -ne $version) { throw "version.txt: $(Get-Content "$app\version.txt")" }
    $missing = $program | Where-Object { -not (Test-Path "$app\$_") }
    if ($missing) { throw "missing: $missing" }
    $true
}

"SourceControl $Version on $((Get-CimInstance Win32_OperatingSystem).Caption), as $(whoami)"
Check 'a person without admin rights, on a computer without the C++ library' {
    $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    -not $me.IsInRole('Administrators') -and $home1 -match 'sam' -and
        -not (Test-Path "$env:SystemRoot\System32\vcruntime140.dll")
}
New-Item -ItemType Directory "$home1\work", "$home1\keys", "$home1\.sc" | Out-Null
Own "$home1\work\game" "$home1\.sc\vault" "$home1\.sc\vault.key" "$home1\keys\recovery.key"
# A PATH of their own, with a variable in it that must stay one.
$path = '%USERPROFILE%\tools;C:\other tools'
Set-ItemProperty HKCU:\Environment Path $path -Type ExpandString

'--- a download that broke'
foreach ($f in 'cut', 'flipped') {
    Keeps "${f}: refused" { (Msi "/i `"$At\$f.msi`"") -ne 0 -and -not (Test-Path $app) -and @(Listed).Count -eq 0 -and (RawPath) -eq $path }
}

'--- install'
Keeps 'the older version installs' { (Msi "/i `"$At\older.msi`"") -eq 0 }
Check 'it is there' { Installed $before }
Check 'the repository and the vault open' { Opens "$home1\work\game" "$home1\.sc\vault" "$home1\.sc\vault.key" }
Check 'PATH has its folder added and is otherwise as it was' {
    if ((RawPath) -ne "$path;$app\bin") { throw (RawPath) }
    (Get-Item HKCU:\Environment).GetValueKind('Path') -eq 'ExpandString'
}
Check 'a new terminal finds sctl' {
    $old = $env:Path
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
    try { (Run "$env:ComSpec" '/c sctl --version') -match '^sc \d' } finally { $env:Path = $old }
}
$shell = New-Object -ComObject WScript.Shell
Check 'the Start menu has the app and a terminal in which sc is SourceControl' {
    $a = $shell.CreateShortcut("$menu\SourceControl.lnk")
    $t = $shell.CreateShortcut("$menu\SourceControl terminal.lnk")
    if ($a.TargetPath -ne "$app\sourcecontrol.exe") { throw "app: $($a.TargetPath)" }
    $o = Run $t.TargetPath ($t.Arguments -replace '^/k ""(.*)""$', '/c ""$1" & sc --version & cd"')
    if ($o -notmatch "(?s)^sc \d.*sc \d.*$([regex]::Escape($home1))") { throw "$($t.TargetPath) $($t.Arguments): $o" }
    $true
}
Check 'the app starts and shows the repository' {
    $o = Run "$app\sourcecontrol.exe" "--repo `"$home1\work\game`" --screen changes --dump-state"
    if ($o -notmatch '"error":null' -or $o -notmatch '"path":"a.txt"') { throw "exit $($script:exit): $o" }
    $true
}

'--- update'
# The worst place for a person's own things: the program's folder.
Own "$app\my-game" "$app\data\my-vault" "$app\data\my.key" "$app\recovery.key"
foreach ($f in 'cut', 'flipped') {
    Keeps "$f over an installed one: refused" { (Msi "/i `"$At\$f.msi`"") -ne 0 }
    Check '   and the old one still works' { (Installed $before) -and (Test-Path "$app\old.dll") -and (Run "$app\sc.exe" '--version') -match '^sc \d' }
}
Keeps 'the update' { (Msi "/i `"$At\this.msi`"") -eq 0 }
Check 'it is there' { Installed $Version }
Check 'files that it no longer has are gone' { -not (Test-Path "$app\old.dll") -and -not (Test-Path "$app\data\gone") }
Check 'both repositories open' {
    (Opens "$app\my-game" "$app\data\my-vault" "$app\data\my.key") -and (Opens "$home1\work\game" "$home1\.sc\vault" "$home1\.sc\vault.key")
}
Check 'PATH has it once' { (RawPath) -eq "$path;$app\bin" }
Keeps 'the same version, built again' { (Msi "/i `"$At\again.msi`"") -eq 0 }
Check 'it is there' { Installed $Version }
Keeps 'an older version over a newer one: refused' { (Msi "/i `"$At\older.msi`"") -ne 0 -and $script:said -match 'A newer SourceControl is installed' }
Check '   and the newer one is there' { Installed $Version }

'--- an update that fails halfway'
# Where the newer one needs a folder, a file is in the way.
[IO.File]::WriteAllText("$app\added", 'mine')
Keeps 'it fails' { (Msi "/i `"$At\newer.msi`"") -ne 0 }
Check '   and the old one is whole again' { (Installed $Version) -and (Opens "$home1\work\game" "$home1\.sc\vault" "$home1\.sc\vault.key") -and (RawPath) -eq "$path;$app\bin" }
Remove-Item "$app\added"

'--- while the app is open'
$i = New-Object Diagnostics.ProcessStartInfo("$app\sourcecontrol.exe", "--repo `"$home1\work\game`" --agent")
$i.UseShellExecute = $false; $i.RedirectStandardError = $true
$open = [Diagnostics.Process]::Start($i)
$line = ''
$until = (Get-Date).AddSeconds(60)
while ((Get-Date) -lt $until -and $line -notmatch '"event":"shown"') {
    $read = $open.StandardError.ReadLineAsync()
    if (-not $read.Wait(60000) -or $null -eq $read.Result) { break }
    $line = $read.Result
}
Check 'the app shows its window' { $line -match '"event":"shown"' }
# Without a window nobody can be asked to close it, so nothing may change.
Check 'an update is refused' { (Msi "/i `"$At\newer.msi`"") -ne 0 }
Check '   and does not close it' { -not $open.HasExited }
Check '   and the old one is whole' { Installed $Version }
if (-not $open.HasExited) { $open.Kill(); $open.WaitForExit() }
Keeps 'closed, the update works' { (Msi "/i `"$At\newer.msi`"") -eq 0 }
Check 'it is there' { (Installed $next) -and (Test-Path "$app\added\file") }
Check 'the app starts' { (Run "$app\sourcecontrol.exe" "--repo `"$home1\work\game`" --dump-state") -match '"error":null' }

'--- remove'
# As Settings does it.
Keeps 'it goes' {
    $u = @(Listed)[0].Remove
    if ($u -notmatch '^MsiExec\.exe /[IX](\{[-0-9A-F]+\})$') { throw $u }
    (Msi "/x $($Matches[1])") -eq 0
}
Check 'only what is theirs is left' {
    $left = @(Get-ChildItem $app -Recurse -Force -File | Where-Object { $_.FullName -notmatch '\\my-game\\|\\my-vault|\\my\.key|\\recovery\.key' })
    if ($left) { throw ($left.FullName -join ', ') }
    @(Listed).Count -eq 0
}
Check 'PATH is as it was before' { if ((RawPath) -ne $path) { throw (RawPath) }; $true }
Check 'nothing is left in the Start menu and the registry' {
    -not (Test-Path "$menu\SourceControl*.lnk") -and -not (Test-Path HKCU:\Software\ROMA\SourceControl)
}


'--- once more, with nothing of theirs in its folder'
Remove-Item $app -Recurse -Force
Keeps 'it installs, only where it always goes' {
    (Msi "/i `"$At\this.msi`" ProgramFolder=`"$home1\elsewhere`" INSTALLFOLDER=`"$home1\elsewhere`"") -eq 0 -and
        (Installed $Version) -and -not (Test-Path "$home1\elsewhere")
}
Keeps 'it goes, by the installer itself' { (Msi "/x `"$At\this.msi`"") -eq 0 }
Check 'its folder too' { -not (Test-Path $app) }

if ($script:bad) { "Something failed: $($script:bad)."; exit 1 }
'All of it works.'
exit 0
