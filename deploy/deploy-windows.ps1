# Swaps a new ptt-server.exe into the server folder and restarts it, the way the hand deploys of 2026-12 did
# (deploy-<commit>.ps1 there): the old program is kept as ptt-server.exe.bak-before-<commit>, ptt-server and its
# livekit-server are stopped, the new one is started through the folder's start-ptt.ps1, and if it isn't running ten
# seconds later the old one goes back. Used by .github/workflows/deploy.yml on the server PC's runner; it can be run by
# hand too, in an administrator's PowerShell:
#   powershell -NoProfile -File deploy\deploy-windows.ps1 -Exe <new ptt-server.exe> -Commit <git commit>
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][string]$Commit,
    [string]$Dir = 'C:\src\ptt-server'
)
$ErrorActionPreference = 'Stop'
# What the runner starts is stopped when its job ends (it tracks processes by this variable); the server must outlive it.
$env:RUNNER_TRACKING_ID = ''
$short = $Commit.Substring(0, [Math]::Min(7, $Commit.Length))
Set-Location $Dir

# The repository is public, and so are its Actions logs: the server log (users, addresses) stays on the PC; only
# whether it started is said here.
function Show-Log { 'server.log: ' + (Get-Item server.log).Length + ' bytes, last written ' + (Get-Item server.log).LastWriteTime }
# Its whole output is swallowed, never cut short: stopping the pipeline early (Select-Object -First) stopped start-ptt.ps1
# before it launched the server (2026-12-04, the first run: the server stayed down).
function Start-Ptt { powershell -NoProfile -File .\start-ptt.ps1 | Out-Null }
function Wait-Running {
    for ($i = 0; $i -lt 15; $i++) { Start-Sleep 2; if (Get-Process ptt-server -ErrorAction SilentlyContinue) { Start-Sleep 8; return [bool](Get-Process ptt-server -ErrorAction SilentlyContinue) } }
    return $false
}

$running = Get-Process ptt-server -ErrorAction SilentlyContinue | Select-Object -First 1
if ($running -and $running.Path -and (Split-Path $running.Path) -ne $Dir) { throw "ptt-server runs from $(Split-Path $running.Path), not $Dir - nothing changed" }

$new = "ptt-server.exe.new-$short"
Copy-Item $Exe $new -Force
"new build: " + (Get-FileHash $new -Algorithm SHA256).Hash
$bak = "ptt-server.exe.bak-before-$short"
if (Test-Path $bak) { $bak = "$bak-" + (Get-Date -Format 'yyyyMMddHHmmss') }
"old: " + (& .\ptt-server.exe version 2>&1 | Out-String).Trim()

Get-Process ptt-server -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 4
if (Get-Process ptt-server -ErrorAction SilentlyContinue) { throw 'ptt-server is still running - nothing changed' }
Get-Process livekit-server -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 2

Move-Item ptt-server.exe $bak
Move-Item $new ptt-server.exe
"new: " + (& .\ptt-server.exe version 2>&1 | Out-String).Trim()
Start-Ptt
if (-not (Wait-Running)) {
    'NEW BUILD NOT RUNNING - rolling back'
    Show-Log
    Get-Process livekit-server -ErrorAction SilentlyContinue | Stop-Process -Force
    Move-Item ptt-server.exe "ptt-server.exe.failed-$short" -Force
    Move-Item $bak ptt-server.exe
    Start-Ptt
    if (-not (Wait-Running)) { throw 'THE OLD PROGRAM DID NOT START EITHER - ptt-server is down; start it with start-ptt.ps1' }
    'rolled back: ' + (& .\ptt-server.exe version 2>&1 | Out-String).Trim()
    throw "ptt-server $short didn't stay up; the old program is back"
}
Show-Log
Get-Process ptt-server, livekit-server -ErrorAction SilentlyContinue | Select-Object Id, Name, StartTime | Format-Table | Out-String
