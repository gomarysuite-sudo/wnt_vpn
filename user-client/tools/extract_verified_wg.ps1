# Read an already verified MSI as data only. Do not invoke Windows Installer
# installation APIs or custom actions. Used on disposable Windows CI only.
param(
    [Parameter(Mandatory=$true)][string]$Msi,
    [Parameter(Mandatory=$true)][string]$OutputDir
)
$ErrorActionPreference = 'Stop'
$msiPath = (Resolve-Path -LiteralPath $Msi).Path
if ((Get-Item -LiteralPath $msiPath).Name -ne 'wireguard-amd64-1.1.1.msi') {
    throw 'Unexpected pinned package filename'
}
if ((Get-AuthenticodeSignature -LiteralPath $msiPath).Status -ne 'Valid') {
    throw 'MSI Authenticode verification failed'
}
$dir = (Resolve-Path -LiteralPath $OutputDir).Path
if (@(Get-ChildItem -LiteralPath $dir -Force).Count -ne 0) {
    throw 'Extraction directory must be empty'
}
$sevenZip = Join-Path $env:ProgramFiles '7-Zip\7z.exe'
if (-not (Test-Path -LiteralPath $sevenZip -PathType Leaf)) {
    throw 'Hosted runner 7-Zip required'
}

# OpenDatabase mode 0 is read-only. Query the actual file identifier and
# sequence rather than guessing a WiX-generated cabinet member name.
$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.OpenDatabase($msiPath, 0)
$view = $db.OpenView('SELECT * FROM File')
$view.Execute()
$fileRows = @()
while ($null -ne ($row = $view.Fetch())) {
    # File, Component_, FileName, FileSize, Version, Language, Attributes, Sequence.
    $name = $row.StringData(3).Split('|')[-1]
    if ($name -ceq 'wg.exe') {
        $fileRows += [pscustomobject]@{
            Id = $row.StringData(1)
            Sequence = $row.IntegerData(8)
            Size = $row.IntegerData(4)
        }
    }
    [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($row)
}
$view.Close()
[void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
if ($fileRows.Count -ne 1 -or $fileRows[0].Id -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,71}$' -or
    $fileRows[0].Sequence -lt 1 -or $fileRows[0].Size -lt 4096 -or $fileRows[0].Size -gt 16777216) {
    throw 'Unexpected wg.exe File table entry'
}
$file = $fileRows[0]
$view = $db.OpenView('SELECT * FROM Media')
$view.Execute()
$media = @()
while ($null -ne ($row = $view.Fetch())) {
    # DiskId, LastSequence, DiskPrompt, Cabinet, VolumeLabel, Source.
    $media += [pscustomobject]@{ Last = $row.IntegerData(2); Cabinet = $row.StringData(4) }
    [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($row)
}
$view.Close()
$candidate = @($media | Where-Object { $_.Last -ge $file.Sequence } | Sort-Object Last | Select-Object -First 1)
if ($candidate.Count -ne 1 -or $candidate[0].Cabinet -notmatch '^#[A-Za-z0-9_][A-Za-z0-9_.-]{0,70}\.cab$') {
    throw 'Expected an embedded cabinet for wg.exe'
}
$cabName = $candidate[0].Cabinet.Substring(1)
# Release database handles before extracting; no MSI execution.
[void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
[void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
[void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)

$cabDir = Join-Path $dir 'cab'
$binDir = Join-Path $dir 'bin'
New-Item -ItemType Directory -Path $cabDir, $binDir | Out-Null
& $sevenZip e -tCompound -spd -y "-o$cabDir" -- $msiPath $cabName
if ($LASTEXITCODE -ne 0) { throw 'Read-only MSI cabinet extraction failed' }
$cab = Join-Path $cabDir $cabName
if (-not (Test-Path -LiteralPath $cab -PathType Leaf) -or
    @(Get-ChildItem -LiteralPath $cabDir -Force).Count -ne 1) {
    throw 'Unexpected MSI cabinet output'
}
& $sevenZip e -tCab -spd -y "-o$binDir" -- $cab $file.Id
if ($LASTEXITCODE -ne 0) { throw 'Read-only wg.exe extraction failed' }
$extracted = Join-Path $binDir $file.Id
if (-not (Test-Path -LiteralPath $extracted -PathType Leaf) -or
    @(Get-ChildItem -LiteralPath $binDir -Force).Count -ne 1 -or
    (Get-Item -LiteralPath $extracted).Length -ne $file.Size) {
    throw 'Unexpected extracted utility'
}
$wg = Join-Path $binDir 'wg.exe'
if ($file.Id -ine 'wg.exe') {
    Move-Item -LiteralPath $extracted -Destination $wg
}
$signature = Get-AuthenticodeSignature -LiteralPath $wg
if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate) {
    throw 'Extracted wg.exe Authenticode verification failed'
}
$sha = (Get-FileHash -LiteralPath $wg -Algorithm SHA256).Hash.ToLowerInvariant()
# Only the fixed genkey/pubkey commands via the existing adapter. No network
# configuration, tunnel services, drivers, elevation or installer execution.
python -m tools.check_real_windows_wg --exe $wg --sha256 $sha --vault (Join-Path $dir 'vault')
if ($LASTEXITCODE -ne 0) { throw 'Native Windows key utility test failed' }
