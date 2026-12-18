# Measuring the Flutter UI on a PC (not for merge)

Measurement task for the ROMA Technicalities chat, on the studio lead's PC. The studio lead approved it on 2026-12-18. It comes from the SourceControl Flutter builder thread.

Goal: measure SourceControl's new Flutter "Changes" screen (Windows release build, compiled ahead of time) on this PC's real GPU, against scui's budgets in SourceControl docs/ui/engine.md:
- first frame under 250 ms
- idle memory under 64 MB
- 4 threads
- idle CPU under 0.1%

The cloud machine, with software GL, measured 190 ms, 275 MB, 28 threads and 0% CPU.

Limits:
- Measure only. Change no settings on this PC, and don't change PATH.
- The only install allowed is the Flutter SDK zip below, unpacked into a folder.
- If `flutter doctor` says Visual Studio's "Desktop development with C++" is missing, stop and report it. Don't install it.
- Push nothing and open no PR. The code is on a detached worktree.
- Bash or PowerShell, your choice; the commands below are PowerShell.

1. Code: in your SourceControl checkout in the ROMA local folder (the message that sent you here names it; clone ROMAGroup/SourceControl there if missing):
   `git fetch origin claude/project-thread-ydrmpb`
   `git worktree add --detach ..\sc-flutter-measure FETCH_HEAD`
   On top of main it holds the app, a measurement-only hook that writes the first-frame time to the file named by $env:BENCH_FIRST_FRAME_FILE, and this file.

2. Flutter SDK 3.50.3
   - Download https://storage.googleapis.com/flutter_infra_release/releases/stable/windows/flutter_windows_3.50.3-stable.zip
   - `(Get-FileHash flutter.zip -Algorithm SHA256).Hash` must equal 83E0F5179ACBEF95A2F01DB609753820296834FB7B4E15907A425726FB9963B3. Stop if it doesn't.
   - Unpack it into a `tools` folder next to the ROMA local folder and call it as `<tools>\flutter\bin\flutter.bat`.
   - Run `flutter config --no-analytics`, then `flutter doctor -v`.

3. Build, in ..\sc-flutter-measure\app:
   - `flutter create --platforms=windows --project-name sc_app .` (keeps the existing lib/ and test/)
   - `flutter pub get`
   - `flutter test` (paste the last line)
   - `flutter build windows --release`
   - The exe is build\windows\x64\runner\Release\sc_app.exe. Note the Release folder's total size.

4. sc and a test repo
   - In the worktree root, run `cargo build --release -p sc`; below, `sc` means `<worktree>\target\release\sc.exe`. If cargo is missing, skip it and measure without SC_BIN; the screen then shows an error banner. Say so.
   - Test repo in $env:TEMP\screpo:
     - `sc init`
     - `.sc-visibility` holding `public **`
     - files f1.txt..f30.txt
     - `sc commit -m first --person tester`
     - then change f1.txt and add new.txt

5. Measure: 3 trials. Close other heavy apps if you can; don't change any setting to do it.
```powershell
$exe = "<worktree>\app\build\windows\x64\runner\Release\sc_app.exe"
$env:SC_BIN = "<worktree>\target\release\sc.exe"   # omit if no cargo
$rows = @()
foreach ($t in 1..3) {
  $ff = Join-Path $env:TEMP "sc_first_frame.txt"; Remove-Item $ff -ErrorAction SilentlyContinue
  $env:BENCH_FIRST_FRAME_FILE = $ff
  $start = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
  $p = Start-Process -FilePath $exe -WorkingDirectory "$env:TEMP\screpo" -PassThru
  $deadline = (Get-Date).AddSeconds(60)
  while (-not ((Test-Path $ff) -and (Get-Content $ff -Raw))) { if ((Get-Date) -gt $deadline) { throw "no first frame" }; Start-Sleep -Milliseconds 5 }
  $first = [int64](Get-Content $ff -Raw) - $start
  Start-Sleep -Seconds 2
  $p.Refresh(); $cpu0 = $p.TotalProcessorTime; $w0 = Get-Date
  $ws = @(); $priv = @(); $thr = @()
  foreach ($i in 1..20) { Start-Sleep -Milliseconds 500; $p.Refresh(); $ws += $p.WorkingSet64; $priv += $p.PrivateMemorySize64; $thr += $p.Threads.Count }
  $p.Refresh(); $cpuPct = ($p.TotalProcessorTime - $cpu0).TotalMilliseconds / ((Get-Date) - $w0).TotalMilliseconds * 100
  $rows += [pscustomobject]@{ trial=$t; first_frame_ms=$first; working_set_mb=[math]::Round(($ws | Measure-Object -Average).Average/1MB,1); private_mb=[math]::Round(($priv | Measure-Object -Average).Average/1MB,1); peak_ws_mb=[math]::Round($p.PeakWorkingSet64/1MB,1); threads=($thr | Measure-Object -Maximum).Maximum; idle_cpu_pct=[math]::Round($cpuPct,3) }
  Stop-Process -Id $p.Id
  Start-Sleep -Seconds 1
}
$rows | Format-Table -AutoSize
```
   CPU percent here: one core = 100, the same as the Linux tool.

6. Report back in the main channel (ROMA Technicalities can't message the builder thread directly). Include:
   - the table
   - GPU: `Get-CimInstance Win32_VideoController | Select Name,DriverVersion`
   - CPU, RAM and Windows version
   - the Release folder's size and the `flutter test` line
   - anything that differed from these steps
   Wakeups per second aren't measured on Windows; say so. Leave the worktree in place.
