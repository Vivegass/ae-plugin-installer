param([Parameter(Mandatory=$true)][string]$Directory)
$ErrorActionPreference = 'Stop'
$file = Join-Path $Directory 'AE.Plugin.Installer.exe'
$sum = (Get-Content -LiteralPath (Join-Path $Directory 'SHA256SUMS.txt') -Raw).Trim()
if ($sum -notmatch '^([0-9a-f]{64})  AE\.Plugin\.Installer\.exe$') { throw 'Invalid checksum file' }
if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $Matches[1]) { throw 'SHA-256 mismatch' }
$version = (Get-Item -LiteralPath $file).VersionInfo.ProductVersion
if ($version -ne '1.1.0') { throw "Unexpected version: $version" }
$temp = Join-Path $env:TEMP ('Pi QA ' + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $temp
$copy = Join-Path $temp 'AE.Plugin.Installer.exe'
Copy-Item -LiteralPath $file -Destination $copy
$proc = Start-Process -FilePath $copy -WorkingDirectory $temp -ArgumentList "--sandbox `"$temp`"" -PassThru
try {
    $limit = (Get-Date).AddSeconds(60)
    do {
        Start-Sleep -Milliseconds 250
        $gui = Get-Process -Name 'AE.Plugin.Installer' -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -eq $copy -and $_.MainWindowTitle -like 'AE Plugin Installer *' } |
            Select-Object -First 1
    } until ($gui -or $proc.HasExited -or (Get-Date) -ge $limit)
    if (!$gui) { throw 'Pi did not display the main window' }
    if (!$gui.CloseMainWindow() -or !$proc.WaitForExit(20000) -or $proc.ExitCode -ne 0) { throw 'Exit failed' }
    "PASS: $version SHA-256, version, sandbox GUI startup and exit"
} finally {
    if ($proc.HasExited) { Remove-Item -LiteralPath $copy }
    if (!(Get-ChildItem -LiteralPath $temp -Force)) { Remove-Item -LiteralPath $temp }
}
