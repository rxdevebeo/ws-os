# Создаёт ВМ WS-OS для разработки. Запускается один раз на хосте Windows.
param([string]$Name = "WS-OS")
. (Join-Path $PSScriptRoot "vbox-common.ps1")

New-Item -ItemType Directory -Force $Out | Out-Null
$comLog = Join-Path $Out "wsos-com1.log"

Invoke-VBox createvm --name $Name --ostype Other_64 --register
# Паравиртуальный интерфейс Minimal объявляет гипервизор в CPUID и сообщает
# частоту TSC (лист 0x40000010). Для типа ОС Other он сам не выбирается.
Invoke-VBox modifyvm $Name --firmware efi64 --cpus 1 --memory 256 `
    --paravirt-provider minimal `
    --nic1 nat --nictype1 virtio --cableconnected1 on `
    --nat-pf1 "wsos-http,tcp,127.0.0.1,8080,10.0.2.15,8080" `
    --uart1 0x3F8 4 --uartmode1 file $comLog
Invoke-VBox storagectl $Name --name SATA --add sata --controller IntelAhci --portcount 2

Write-Host "ВМ $Name создана. Лог COM1: $comLog"
Write-Host "Проверьте, что Secure Boot в настройках ВМ выключен."
