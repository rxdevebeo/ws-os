param(
    [Parameter(Mandatory = $true)]
    [string] $Repo,
    [string] $Project,
    [string] $Distro,
    [ValidateSet('tcg', 'auto', 'kvm')]
    [string] $Accelerator = 'tcg',
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]] $WsosArgs = @('help')
)

$ErrorActionPreference = 'Stop'
if (!$Project) {
    $Project = $Repo
}
if (!$Repo.StartsWith('/') -or !$Project.StartsWith('/')) {
    throw 'Repo and Project must be absolute Linux paths inside the WSL2 distribution.'
}

$wsl = Get-Command wsl.exe -CommandType Application -ErrorAction SilentlyContinue
if (!$wsl) {
    throw 'wsl.exe is unavailable. Install and configure a WSL2 distribution first.'
}

$wslArgs = @()
if ($Distro) {
    $wslArgs += @('--distribution', $Distro)
}
$wslArgs += @('--cd', $Project, '--exec', 'env', "WSOS_QEMU_ACCEL=$Accelerator")
$wslArgs += @('bash', '-l', "$($Repo.TrimEnd('/'))/tools/wsos")
$wslArgs += $WsosArgs

& $wsl.Source @wslArgs
exit $LASTEXITCODE
