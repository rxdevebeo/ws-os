# Общие функции для скриптов VirtualBox на хосте Windows. Подключается через dot-sourcing.
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Out = Join-Path $Root "out"

$VBoxManage = (Get-Command VBoxManage -ErrorAction SilentlyContinue).Source
if (-not $VBoxManage) {
    $VBoxManage = Join-Path $env:ProgramFiles "Oracle\VirtualBox\VBoxManage.exe"
}
if (-not (Test-Path $VBoxManage)) {
    throw "VBoxManage не найден ни в PATH, ни в $VBoxManage"
}

# Успех определяется только кодом возврата. В Windows PowerShell 5.1 при
# ErrorActionPreference=Stop любая строка stderr внешней программы (например,
# предупреждение VirtualBox) становится фатальной ошибкой, поэтому на время
# вызова режим ослабляется, а stderr печатается как обычный текст.
function Invoke-VBox {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $VBoxManage @args 2>&1 | ForEach-Object { "$_" } | Write-Host }
    finally { $ErrorActionPreference = $saved }
    if ($LASTEXITCODE -ne 0) { throw "VBoxManage $($args -join ' ') завершился с кодом $LASTEXITCODE" }
}

# Вызов, ошибка которого ожидаема и не важна (например, отключение ещё не
# подключённого диска при первом запуске). Вывод и код возврата отбрасываются.
function Invoke-VBoxIgnoreErrors {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $VBoxManage @args 2>&1 | Out-Null }
    finally { $ErrorActionPreference = $saved }
}

# Состояние ВМ из showvminfo: running, paused, poweroff, aborted, saved и т. д.
function Get-VMState([string]$Name) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { $info = & $VBoxManage showvminfo $Name --machinereadable 2>$null }
    finally { $ErrorActionPreference = $saved }
    if ($LASTEXITCODE -ne 0) { throw "ВМ $Name не найдена, создайте её: tools\vbox-create.ps1" }
    ($info | Where-Object { $_ -like 'VMState=*' }) -replace '^VMState="(.*)"$', '$1'
}

# Выключает ВМ, если она работает, и ждёт, пока VirtualBox освободит её диски.
# Ядро WS-OS после работы останавливает CPU, но ВМ при этом остаётся включённой.
function Stop-WsosVM([string]$Name) {
    $state = Get-VMState $Name
    if ($state -eq "saved") {
        Invoke-VBox discardstate $Name
    } elseif ($state -notin @("poweroff", "aborted")) {
        Write-Host "ВМ $Name в состоянии $state, выключаю"
        Invoke-VBox controlvm $Name poweroff
    }
    for ($i = 0; $i -lt 30; $i++) {
        $state = Get-VMState $Name
        if ($state -in @("poweroff", "aborted")) {
            # Сессия VirtualBox закрывается чуть позже смены состояния.
            Start-Sleep -Seconds 1
            return
        }
        Start-Sleep -Seconds 1
    }
    throw "ВМ $Name не выключилась за 30 секунд (состояние $state)"
}

# Ждёт, пока сервер WS-OS ответит на /healthz: после startvm прошивка UEFI
# и загрузка занимают несколько секунд.
function Wait-WsosReady([string]$Url, [int]$TimeoutSeconds = 60) {
    for ($i = 0; $i -lt $TimeoutSeconds; $i++) {
        $saved = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $code = & curl.exe --silent --max-time 1 --output NUL --write-out "%{http_code}" "$Url/healthz"
        $ErrorActionPreference = $saved
        if ("$code" -eq "200") { return }
        Start-Sleep -Seconds 1
    }
    throw "сервер $Url не ответил на /healthz за $TimeoutSeconds с; ВМ запущена?"
}

# Строки лога COM1 по шаблону. VirtualBox держит файл открытым на запись,
# поэтому он открывается с общим доступом.
function Get-ComLogLines([string]$Pattern) {
    $path = Join-Path $Out "wsos-com1.log"
    if (-not (Test-Path $path)) { return @() }
    $stream = [IO.File]::Open($path, "Open", "Read", "ReadWrite")
    try { $text = (New-Object IO.StreamReader($stream)).ReadToEnd() }
    finally { $stream.Dispose() }
    $text -split "`r?`n" | Where-Object { $_ -match $Pattern }
}
