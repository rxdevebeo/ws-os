# Замер этапа 3 на хосте Windows: отзывчивость /healthz во время медленного скачивания.
# ВМ должна быть запущена (vbox-update.ps1 -Start). Скачивание останавливается после замера.
param(
    [string]$Url = "http://127.0.0.1:8080",
    # Путь медленного скачивания; по умолчанию /test/stream/<Length>.
    # Для файла сайта, например -Path /BIG.BIN, длина берётся из ответа.
    [string]$Path = "",
    [string]$Rate = "64K",
    [long]$Length = 64MB,
    [int]$Count = 20,
    [int]$MaxMs = 500,
    [int]$WarmupSeconds = 5
)
. (Join-Path $PSScriptRoot "vbox-common.ps1")

$invariant = [Globalization.CultureInfo]::InvariantCulture
Write-Host "VirtualBox $(& $VBoxManage --version)"
if (-not $Path) { $Path = "/test/stream/$Length" }
Wait-WsosReady $Url
Write-Host "Медленное скачивание: $Path со скоростью $Rate"

$slow = Start-Process -FilePath curl.exe -NoNewWindow -PassThru -ArgumentList @(
    "--silent", "--fail", "--limit-rate", $Rate, "--output", "NUL", "$Url$Path")
Start-Sleep -Seconds $WarmupSeconds
if ($slow.HasExited) { throw "скачивание завершилось раньше замера (код $($slow.ExitCode))" }

# Имена переменных в PowerShell не различают регистр: $worstMs не должна совпасть с параметром.
$worstMs = 0
$failures = 0
for ($i = 1; $i -le $Count; $i++) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = & curl.exe --silent --max-time 2 --output NUL `
        --write-out "%{http_code} %{time_connect} %{time_starttransfer} %{time_total}" "$Url/healthz"
    $ErrorActionPreference = $saved
    $code, $times = "$out".Split(" ", 2)
    $connectMs, $firstByteMs, $ms = "$times".Split(" ") | ForEach-Object { [int]([double]::Parse($_, $invariant) * 1000) }
    if ($code -ne "200") { $failures++ }
    if ($ms -gt $worstMs) { $worstMs = $ms }
    Write-Host ("{0,2}: {1} {2,4} мс (соединение {3} мс, первый байт {4} мс)" -f $i, $code, $ms, $connectMs, $firstByteMs)
    Start-Sleep -Milliseconds 200
}

$stillRunning = -not $slow.HasExited
if ($stillRunning) { Stop-Process -Id $slow.Id }

Write-Host ""
Write-Host "Счётчики гостя:"
& curl.exe --silent --max-time 2 "$Url/metrics"

Write-Host ""
if (-not $stillRunning) {
    Write-Host "НЕ ПРОЙДЕНО: скачивание закончилось во время замера"
} elseif ($failures -gt 0 -or $worstMs -gt $MaxMs) {
    Write-Host "НЕ ПРОЙДЕНО: ошибок $failures, максимум $worstMs мс (порог $MaxMs мс)"
} else {
    Write-Host "ПРОЙДЕНО: $Count из $Count ответов 200, максимум $worstMs мс (порог $MaxMs мс)"
}
