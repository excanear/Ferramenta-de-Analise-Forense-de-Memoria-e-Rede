# Junta em dist, na raiz do repositório, o que vai para a página de versões: o instalador e um .zip que roda sem instalar.
# Rode antes, na pasta app: npm run resources e npm run app:build.
param([string]$Build = "$PSScriptRoot\..\..\target\release")
$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path $PSScriptRoot)
$dist = Join-Path $repo 'dist'
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory "$dist\app" | Out-Null

'dfir-forensics-toolkit.exe', 'ForensicCollector.exe', 'analyzer.jar', 'runtime' | ForEach-Object { Copy-Item "$Build\$_" "$dist\app" -Recurse }
Copy-Item "$repo\README.md", "$repo\LICENSE" "$dist\app"
Copy-Item "$repo\docs" "$dist\app" -Recurse
Compress-Archive "$dist\app\*" "$dist\DFIR-Forensics-Toolkit-win-x64.zip"

$version = (Get-Content "$PSScriptRoot\..\app\package.json" -Raw | ConvertFrom-Json).version
Copy-Item "$Build\bundle\nsis\*_${version}_x64-setup.exe" "$dist\DFIR-Forensics-Toolkit-$version-setup.exe"
Get-ChildItem $dist -File | ForEach-Object { Write-Host "$($_.Name): $([math]::Round($_.Length / 1MB)) MB" }
