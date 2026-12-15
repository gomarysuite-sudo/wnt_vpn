$ErrorActionPreference = 'Stop'
Set-Location user-client
python -m pip install cryptography==44.0.3
if ($LASTEXITCODE -ne 0) { throw 'pip failed' }
python -m unittest discover -s tools -p test_windows_release.py -v
if ($LASTEXITCODE -ne 0) { throw 'unit tests failed' }
$env:RUNNER_TEMP = [System.IO.Path]::GetTempPath()
$dir = Join-Path $env:RUNNER_TEMP ("wnt-msi-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
try {
  python -m wnt_user.windows_release --output-dir $dir
  if ($LASTEXITCODE -ne 0) { throw "Upstream release verification failed" }
  $msi = Join-Path $dir "wireguard-amd64-1.1.1.msi"
  $signature = Get-AuthenticodeSignature -LiteralPath $msi
  if ($signature.Status -ne "Valid" -or -not $signature.SignerCertificate) {
    throw "Windows Authenticode verification failed"
  }
  Write-Output ("Verified Authenticode signer: " + $signature.SignerCertificate.Subject)
  $extract = Join-Path $dir "extracted"
  New-Item -ItemType Directory -Path $extract -ErrorAction Stop | Out-Null
  # Release COM handles at child process exit before cleanup.
  pwsh -NoLogo -NoProfile -File ./tools/extract_verified_wg.ps1 -Msi $msi -OutputDir $extract
  if ($LASTEXITCODE -ne 0) { throw "Native utility extraction or test failed" }
} finally {
  Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop
}
