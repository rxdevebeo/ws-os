# Проверка сайта на хосте Windows (этапы 4–5): содержимое и поведение HTTP.
# ВМ должна быть запущена с образом из tools/build.sh (vbox-update.ps1 -Start).
param(
    [string]$Url = "http://127.0.0.1:8080"
)
. (Join-Path $PSScriptRoot "vbox-common.ps1")

$root = Split-Path $PSScriptRoot -Parent
$failures = 0

function Report([bool]$ok, [string]$what) {
    if ($ok) { Write-Host "ok    $what" } else { Write-Host "FAIL  $what"; $script:failures++ }
}

# Код ответа; --path-as-is не даёт curl убрать «..» из пути.
function Get-Code([string]$method, [string]$path) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $code = & curl.exe --silent --path-as-is --max-time 5 --output NUL --write-out "%{http_code}" `
        --request $method "$Url$path"
    $ErrorActionPreference = $saved
    "$code"
}

function Get-Headers([string[]]$curlArgs) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $headers = & curl.exe --silent --max-time 5 --dump-header - --output NUL @curlArgs
    $ErrorActionPreference = $saved
    $headers -join "`n"
}

function Test-SameFile([string]$a, [string]$b) {
    (Test-Path $a) -and (Test-Path $b) -and
        ((Get-FileHash $a -Algorithm SHA256).Hash -eq (Get-FileHash $b -Algorithm SHA256).Hash)
}

Write-Host "VirtualBox $(& $VBoxManage --version)"
Wait-WsosReady $Url
Get-ComLogLines "site: content from|ahci: port" | ForEach-Object { Write-Host "COM1: $_" }
$tmp = Join-Path $env:TEMP "wsos-test-site"
New-Item -ItemType Directory -Force $tmp | Out-Null

& curl.exe --silent --fail --max-time 5 --output "$tmp\index.htm" "$Url/"
Report (Test-SameFile "$tmp\index.htm" "$root\site\INDEX.HTM") "GET / совпадает с site\INDEX.HTM"
& curl.exe --silent --fail --max-time 5 --output "$tmp\docs.htm" "$Url/docs/"
Report (Test-SameFile "$tmp\docs.htm" "$root\site\DOCS\INDEX.HTM") "GET /docs/ совпадает с site\DOCS\INDEX.HTM"

$headers = Get-Headers @("$Url/")
Report ($headers -match "(?im)^content-type: text/html; charset=utf-8") "GET /: Content-Type text/html"
$size = (Get-Item "$root\site\INDEX.HTM").Length
$headers = Get-Headers @("--head", "$Url/INDEX.HTM")
Report ($headers -match "(?im)^content-length: $size\s*$") "HEAD /INDEX.HTM: Content-Length $size"

foreach ($case in @(
        @("404", "GET", "/NOPE.HTM"),
        @("404", "GET", "/longfilename.htm"),
        @("400", "GET", "/../INDEX.HTM"),
        @("400", "GET", "/a%20b"),
        @("405", "POST", "/INDEX.HTM"))) {
    $code = Get-Code $case[1] $case[2]
    Report ($code -eq $case[0]) "$($case[1]) $($case[2]) -> $code (ожидается $($case[0]))"
}
$headers = Get-Headers @("--request", "DELETE", "$Url/")
Report ($headers -match "(?im)^allow: GET, HEAD") "405 с заголовком Allow: GET, HEAD"

$big = "$root\out\gen\BIG.BIN"
$watch = [Diagnostics.Stopwatch]::StartNew()
& curl.exe --silent --fail --max-time 300 --output "$tmp\big.bin" "$Url/BIG.BIN"
$seconds = $watch.Elapsed.TotalSeconds
Report (Test-SameFile "$tmp\big.bin" $big) ("BIG.BIN: SHA-256 совпадает с out\gen\BIG.BIN ({0:N1} с)" -f $seconds)
Remove-Item -Recurse -Force $tmp

Write-Host ""
Write-Host "Счётчики гостя:"
& curl.exe --silent --max-time 2 "$Url/metrics"
Write-Host ""
if ($failures -eq 0) { Write-Host "ПРОЙДЕНО" } else { Write-Host "НЕ ПРОЙДЕНО: проверок с ошибкой $failures" }
