# Quick static checks for 2.0.4
$ErrorActionPreference='Stop'
$js = Get-Content "$PSScriptRoot\public\sentinel-fix-2.0.4.js" -Raw
@('window.simulate','window.runPentest','/api/v1/security/simulate-attack','/api/v1/pentest/run') | ForEach-Object { if ($js -notmatch [regex]::Escape($_)) { throw "Missing: $_" } else { Write-Host "OK $_" } }
Write-Host 'All 2.0.4 static checks passed.'
