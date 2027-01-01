# Teste de ponta a ponta: coleta neste computador, analisa e confere com o Windows.
# Compile antes o coletor e o analisador. Os arquivos ficam em uma pasta temporária, apagada no fim.
param(
    [string]$Collector = "$PSScriptRoot\..\collector-cs\bin\Release\net8.0-windows\ForensicCollector.exe",
    [string]$Analyzer = "$PSScriptRoot\..\analyzer-java\target\analyzer.jar",
    [string]$Java = (Get-Command java).Source
)
$ErrorActionPreference = 'Stop'
$Collector = (Resolve-Path $Collector).Path
$Analyzer = (Resolve-Path $Analyzer).Path
$Java = (Resolve-Path $Java).Path
$work = Join-Path ([IO.Path]::GetTempPath()) "fpkg-e2e-$([guid]::NewGuid())"
New-Item -ItemType Directory $work | Out-Null
$script:failures = 0

function Assert-That($name, $condition) {
    if ($condition) { Write-Host "ok    $name" } else { Write-Host "FALHA $name" -ForegroundColor Red; $script:failures++ }
}
function Start-Tool($exe, $arguments, $log) {
    $p = Start-Process $exe -ArgumentList $arguments -WorkingDirectory $work -NoNewWindow -PassThru `
        -RedirectStandardOutput "$work\$log.out" -RedirectStandardError "$work\$log.err"
    $null = $p.Handle # Sem isto, o ExitCode fica vazio
    $p
}
function Invoke-Tool($exe, $arguments, $log) { $p = Start-Tool $exe $arguments $log; $p.WaitForExit(); $p.ExitCode }
function Invoke-Analyzer($package, $password, $name) {
    Invoke-Tool $Java "-jar `"$Analyzer`" $package $password $name.pdf --no-network --ioc-json saida\$name.json" "a-$name"
}
function Edit-Byte($source, $target, [int]$index) {
    $bytes = [IO.File]::ReadAllBytes("$work\$source")
    if ($index -lt 0) { $index += $bytes.Length }
    $bytes[$index] = $bytes[$index] -bxor 1
    [IO.File]::WriteAllBytes("$work\$target", $bytes)
}

$rsa = [Security.Cryptography.RSA]::Create(2048)
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$child = $null
try {
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Teste E2E', $rsa,
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $certificate = $request.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(1))
    [IO.File]::WriteAllBytes("$work\teste.pfx", $certificate.Export('Pfx', 'pw'))

    # Evidências conhecidas: uma porta em escuta e um processo assinado por catálogo
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $child = Start-Process cmd.exe '/k title e2e' -WindowStyle Hidden -PassThru

    Write-Host '== Coleta'
    $jobs = @(
        (Start-Tool $Collector 'aes.fpkg Senha@1 --json --log c1.log' 'aes'),
        (Start-Tool $Collector 'hmac.fpkg Senha@1 --no-encrypt --hmac --log c2.log' 'hmac'),
        (Start-Tool $Collector 'nova\sign.fpkg Senha@1 --sign --pfx teste.pfx --pfx-pass pw --log c3.log' 'sign'))
    $jobs | ForEach-Object { $_.WaitForExit() }
    Assert-That 'as três coletas terminam com código 0' (-not ($jobs | Where-Object { $_.ExitCode -ne 0 }))
    Move-Item "$work\nova\sign.fpkg" "$work\sign.fpkg"

    $ev = Get-Content "$work\aes.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $running = @(Get-Process).Count
    Assert-That "processos: $($ev.Processes.Count) coletados, $running agora" ([math]::Abs($ev.Processes.Count - $running) -lt 40)
    Assert-That 'nenhum processo oculto falso' (-not ($ev.Processes | Where-Object IsHiddenCandidate))
    $cmd = $ev.Processes | Where-Object Pid -eq $child.Id
    Assert-That "cmd.exe: nome, pai, caminho e linha de comando" ($cmd.Name -eq 'cmd.exe' -and $cmd.ParentPid -eq $PID -and $cmd.Path -like '*\cmd.exe' -and $cmd.CommandLine -like '*title e2e*')
    Assert-That "cmd.exe: assinatura de catálogo válida, da Microsoft" ($cmd.SignatureStatus -eq 'Valid' -and $cmd.Publisher -like '*Microsoft*')
    Assert-That 'cmd.exe: SHA-256' ($cmd.Sha256 -eq (Get-FileHash $cmd.Path).Hash)
    $different = @($ev.Processes | Where-Object Path | Group-Object Path | Select-Object -First 25 | Where-Object {
        ((Get-AuthenticodeSignature -LiteralPath $_.Name).Status -eq 'Valid') -ne $_.Group[0].IsSigned })
    Assert-That 'assinaturas iguais às do Get-AuthenticodeSignature' ($different.Count -eq 0)
    $different | ForEach-Object { Write-Host "      $($_.Name)" }
    $mine = $ev.Connections | Where-Object { $_.LocalPort -eq $port -and $_.Pid -eq $PID -and $_.Protocol -eq 'TCP' }
    Assert-That 'porta em escuta encontrada' ($mine.State -eq 'Listen' -and $mine.LocalAddress -eq '127.0.0.1')
    $tasks = @($ev.ScheduledTasks.TaskPath | Sort-Object -Unique).Count
    $expected = @(Get-ScheduledTask).Count
    Assert-That "tarefas agendadas: $tasks de $expected" ($tasks -gt 0 -and [math]::Abs($tasks - $expected) -le 3)

    Write-Host '== Andamento em JSON e seleção de itens'
    $env:FPKG_PASSWORD = 'Senha@1'
    $env:FPKG_PFX_PASSWORD = 'pw'
    $code = Invoke-Tool $Collector 'parte.fpkg - --only startup,ifeo --progress-json --sign --pfx teste.pfx --pfx-pass - --log c4.log' 'parte'
    Remove-Item Env:FPKG_PASSWORD, Env:FPKG_PFX_PASSWORD
    $events = @(Get-Content "$work\parte.out" -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json })
    Assert-That 'cada linha é um evento, e a última é o pacote' ($code -eq 0 -and $events[-1].event -eq 'package' -and $events[-1].fingerprint -eq (Get-FileHash -InputStream ([IO.MemoryStream]::new($certificate.RawData))).Hash)
    Assert-That 'só os itens pedidos foram coletados' ((@($events | Where-Object state -eq 'done').step -join ',') -eq 'startup,ifeo' -and @($events | Where-Object state -eq 'skipped').Count -eq 6)
    Assert-That 'item desconhecido: código 1' ((Invoke-Tool $Collector 'e.fpkg s --only nada' 'e0') -eq 1)

    Write-Host '== Análise'
    Edit-Byte 'aes.fpkg' 'aes-x.fpkg' 5000
    Edit-Byte 'hmac.fpkg' 'hmac-x.fpkg' 5000
    Edit-Byte 'sign.fpkg' 'sign-x.fpkg' -20
    $jobs = @{}
    foreach ($name in 'aes', 'hmac', 'sign', 'aes-x', 'hmac-x', 'sign-x') {
        $jobs[$name] = Start-Tool $Java "-jar `"$Analyzer`" $name.fpkg Senha@1 $name.pdf --no-network --ioc-json saida\$name.json" "a-$name"
    }
    $jobs.Values | ForEach-Object { $_.WaitForExit() }
    foreach ($name in 'aes', 'hmac', 'sign') {
        Assert-That "$name`: relatório gerado" ($jobs[$name].ExitCode -eq 0 -and (Test-Path "$work\$name.pdf") -and (Test-Path "$work\saida\$name.json"))
    }
    Assert-That 'assinatura intacta aceita' (-not (Select-String 'assinatura digital' "$work\a-sign.err"))
    Assert-That 'assinatura alterada apontada' ([bool](Select-String 'assinatura digital' "$work\a-sign-x.err"))
    foreach ($name in 'aes-x', 'hmac-x') {
        Assert-That "$name`: pacote alterado recusado" ($jobs[$name].ExitCode -eq 2 -and -not (Test-Path "$work\$name.pdf"))
    }
    Assert-That 'senha errada recusada' ((Invoke-Analyzer 'aes.fpkg' 'errada' 'errada') -eq 2)
    $env:FPKG_PASSWORD = 'Senha@1'
    Assert-That 'senha por variável de ambiente' ((Invoke-Analyzer 'aes.fpkg' '-' 'ambiente') -eq 0)
    $findings = Get-Content "$work\saida\aes.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-That 'porta em escuta não vira conexão externa' (-not ($findings | Where-Object { $_.attackId -eq 'T1571' -and $_.detail -match '(0\.0\.0\.0|\[::\]):' }))

    Write-Host '== Uso incorreto'
    Assert-That '--help mostra o uso' ((Invoke-Tool $Collector '--help' 'ajuda') -eq 0 -and (Select-String 'Uso: ForensicCollector' "$work\ajuda.out" -Quiet))
    Assert-That 'opção desconhecida: código 1' ((Invoke-Tool $Collector 'e.fpkg s --hmca' 'e1') -eq 1)
    Assert-That 'PFX inexistente: código 1' ((Invoke-Tool $Collector 'e.fpkg s --sign --pfx nada.pfx' 'e2') -eq 1)
    Assert-That 'senha do PFX errada: código 2' ((Invoke-Tool $Collector 'e.fpkg s --sign --pfx teste.pfx --pfx-pass x' 'e3') -eq 2)
    Assert-That 'nenhum pacote gravado nesses casos' (-not (Test-Path "$work\e.fpkg"))
}
finally {
    Remove-Item Env:FPKG_PASSWORD -ErrorAction SilentlyContinue
    $listener.Stop()
    if ($child -and -not $child.HasExited) { $child.Kill() }
    if ($script:failures -gt 0) { Get-ChildItem $work -Filter *.err | Where-Object Length | ForEach-Object { "--- $($_.Name)"; Get-Content $_.FullName -TotalCount 5 } }
    Remove-Item $work -Recurse -Force
}
if ($script:failures -gt 0) { throw "$script:failures verificações falharam." }
Write-Host 'Tudo certo.'
