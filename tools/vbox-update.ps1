# Пересоздаёт загрузочный VDI из out/wsos-uefi.img (порт SATA 0) и диск контента
# из out/content.img (порт 1) и подключает их к ВМ.
# convertfromraw каждый раз создаёт диск с новым UUID, поэтому старый диск
# сначала отключается и удаляется из реестра VirtualBox.
# Работающая ВМ сначала выключается: она держит VDI открытым.
# Хранилище переменных UEFI сбрасывается, чтобы прошивка нашла новый образ.
# С ключом -Start запускает ВМ без окна; лог COM1 очищается перед запуском.
# -MemoryMB задаёт память ВМ (Bun нужно 2048 и больше; 0 — не менять).
# Порт приложения 3000 пробрасывается всегда: 127.0.0.1:3000 хоста → гость.
param([string]$Name = "WS-OS", [switch]$Start, [int]$MemoryMB = 0)
. (Join-Path $PSScriptRoot "vbox-common.ps1")

$disks = @(
    @{ Port = 0; Img = (Join-Path $Out "wsos-uefi.img"); Vdi = (Join-Path $Out "wsos-boot.vdi") },
    @{ Port = 1; Img = (Join-Path $Out "content.img"); Vdi = (Join-Path $Out "wsos-content.vdi") }
)
foreach ($disk in $disks) {
    if (-not (Test-Path $disk.Img)) { throw "нет образа $($disk.Img), соберите его: tools/build.sh" }
}

Stop-WsosVM $Name

# Профиль мог поменяться после создания ВМ: применяем настройки, которые
# появились позже vbox-create.ps1. Повторное применение безопасно.
Invoke-VBox modifyvm $Name --paravirt-provider minimal
# Правило с тем же именем добавить повторно нельзя: сначала удаляем.
Invoke-VBoxIgnoreErrors modifyvm $Name --nat-pf1 delete wsos-app
Invoke-VBox modifyvm $Name --nat-pf1 "wsos-app,tcp,127.0.0.1,3000,10.0.2.15,3000"
if ($MemoryMB -gt 0) {
    Invoke-VBox modifyvm $Name --memory $MemoryMB
}

foreach ($disk in $disks) {
    # При первом запуске диска ещё нет, ошибки отключения игнорируем.
    Invoke-VBoxIgnoreErrors storageattach $Name --storagectl SATA --port $disk.Port --device 0 --medium none
    Invoke-VBoxIgnoreErrors closemedium disk $disk.Vdi --delete
    if (Test-Path $disk.Vdi) { Remove-Item $disk.Vdi }

    Invoke-VBox convertfromraw $disk.Img $disk.Vdi --format VDI
    Invoke-VBox storageattach $Name --storagectl SATA --port $disk.Port --device 0 --type hdd --medium $disk.Vdi
}

# Прошивка EFI запоминает загрузочную запись с GUID раздела, а bootloader
# создаёт GPT с новыми GUID при каждой сборке. Старая запись к новому диску
# не подходит, и прошивка уходит в PXE. Сброс хранилища переменных UEFI
# заставляет её заново найти \EFI\BOOT\BOOTX64.EFI, как при первом запуске.
Invoke-VBox modifynvram $Name inituefivarstore

$attached = & $VBoxManage showvminfo $Name --machinereadable |
    Where-Object { $_ -like '"SATA-[01]-0"=*' }
Write-Host "Диски: $($attached -join ', ')"

if ($Start) {
    $comLog = Join-Path $Out "wsos-com1.log"
    if (Test-Path $comLog) { Clear-Content $comLog }
    Invoke-VBox startvm $Name --type headless
    Write-Host "ВМ запущена. Лог COM1: $comLog"
}
