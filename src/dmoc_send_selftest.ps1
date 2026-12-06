<#
  dmoc_send_selftest.ps1  --  thin wrapper; the checks live inside dmoc_send.ps1
  -----------------------------------------------------------------------------
  Exit code 0 = all checks passed, 1 = at least one failed.
  Verifies: template lengths 954/906, packet field invariants, byte-for-byte
  equality of the embedded literals against both the extractor JSON and the
  upstream python source, packet-builder behaviour, and overflow rejection.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$main = Join-Path $PSScriptRoot 'dmoc_send.ps1'
if (-not (Test-Path -LiteralPath $main)) {
    Write-Host "FAIL  dmoc_send.ps1 not found next to this wrapper: $main"
    exit 1
}
& $main -SelfTest
exit $LASTEXITCODE
