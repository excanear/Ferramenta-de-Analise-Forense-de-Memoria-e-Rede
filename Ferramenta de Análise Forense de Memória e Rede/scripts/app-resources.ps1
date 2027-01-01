# Prepara o que vai dentro do aplicativo: o coletor, o analisador e um Java reduzido, para ninguém precisar instalar nada.
# Precisa do .NET SDK 8, do Maven e de um JDK 17 ou superior (JAVA_HOME ou PATH).
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$tauri = Join-Path $root 'app\src-tauri'
function Assert-Exit($what) { if ($LASTEXITCODE) { throw "$what falhou (código $LASTEXITCODE)." } }

dotnet publish "$root\collector-cs" -c Release -r win-x64 --self-contained true -o "$tauri\binaries" -p:PublishSingleFile=true `
    -p:DebugType=none -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true `
    -p:AssemblyName=ForensicCollector-x86_64-pc-windows-msvc
Assert-Exit 'A compilação do coletor'

mvn -B -ntp -q -f "$root\analyzer-java\pom.xml" clean package
Assert-Exit 'A compilação do analisador'
$resources = Join-Path $tauri 'resources'
if (Test-Path $resources) { Remove-Item $resources -Recurse -Force }
New-Item -ItemType Directory $resources | Out-Null
Copy-Item "$root\analyzer-java\target\analyzer.jar" $resources

$jlink = if ($env:JAVA_HOME -and (Test-Path "$env:JAVA_HOME\bin\jlink.exe")) { "$env:JAVA_HOME\bin\jlink.exe" } else { (Get-Command jlink).Source }
& $jlink --add-modules java.base,java.desktop,java.naming,java.sql,jdk.crypto.ec --strip-debug --no-header-files --no-man-pages --output "$resources\runtime"
Assert-Exit 'O jlink'
# O jlink deixa as licenças só para leitura, e a compilação seguinte não conseguiria substituí-las
Get-ChildItem "$resources\runtime" -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }
& "$resources\runtime\bin\java.exe" -jar "$resources\analyzer.jar" --help | Out-Null
Assert-Exit 'O analisador com o Java embutido'
Write-Host "Pronto: $([math]::Round((Get-ChildItem $resources -Recurse -File | Measure-Object Length -Sum).Sum / 1MB)) MB de recursos."
