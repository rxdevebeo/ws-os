# WS-OS VM launcher for VMware Workstation and VirtualBox.
#
# Starts the ready image out\wsos-vm\wsos.img (single UEFI disk: bootloader,
# kernel with embedded site ramdisk and demo SSH keys) without any manual VM
# setup, then shows the COM1 console live in this window and exposes the guest
# HTTP (8080) and SSH (22) on 127.0.0.1.
#
#   -Hypervisor auto|vmware|virtualbox   default auto: VMware if installed
#   -MemoryMB N                          guest memory, default 1024
#   -HttpPort N                          local HTTP port, default 8080 (next free if busy)
#   -SshPort N                           local SSH port, default 2222 (next free if busy)
#   -Stop                                stop the WS-OS VM and exit
#
# Press Ctrl+C to stop the VM (the console stops with it).
param(
    [ValidateSet('auto', 'vmware', 'virtualbox')]
    [string]$Hypervisor = 'auto',
    [int]$MemoryMB = 1024,
    [int]$HttpPort = 0,
    [int]$SshPort = 0,
    [switch]$Stop
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$bundle = Join-Path $root 'out\wsos-vm'
$img = Join-Path $bundle 'wsos.img'
$sshDir = Join-Path $bundle 'ssh'
$sshKey = Join-Path $sshDir 'id_ed25519'
$knownHosts = Join-Path $sshDir 'known_hosts'
$vmwareDir = Join-Path $bundle 'vmware'
$vboxDir = Join-Path $bundle 'virtualbox'
$vboxName = 'WSOS-VM'
$vmx = Join-Path $vmwareDir 'wsos.vmx'

function Find-Tool([string]$Name, [string[]]$Dirs) {
    foreach ($dir in $Dirs) {
        $path = Join-Path $dir $Name
        if (Test-Path $path) { return $path }
    }
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}
$vmrun = Find-Tool 'vmrun.exe' @('C:\Program Files\VMware\VMware Workstation', 'C:\Program Files (x86)\VMware\VMware Workstation')
$vdm = Find-Tool 'vmware-vdiskmanager.exe' @('C:\Program Files\VMware\VMware Workstation', 'C:\Program Files (x86)\VMware\VMware Workstation')
$vbox = Find-Tool 'VBoxManage.exe' @('C:\Program Files\Oracle\VirtualBox')

function Test-PortFree([int]$Port) {
    $listener = $null
    try {
        $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $Port)
        $listener.Start()
        return $true
    } catch {
        return $false
    } finally {
        if ($listener) { $listener.Stop() }
    }
}

function Stop-WsosVmware {
    if ($vmrun -and (Test-Path $vmx)) {
        $list = & $vmrun -T ws list 2>$null
        if ($list -and ($list -match [regex]::Escape($vmx))) {
            & $vmrun -T ws stop $vmx hard | Out-Null
            Start-Sleep -Seconds 2
        }
    }
}
function Stop-WsosVbox {
    if ($vbox) {
        $running = & $vbox list runningvms 2>$null
        if ($running -and ($running -match ('"' + [regex]::Escape($vboxName) + '"'))) {
            & $vbox controlvm $vboxName poweroff | Out-Null
            Start-Sleep -Seconds 2
        }
    }
}

if ($Stop) {
    Stop-WsosVmware
    Stop-WsosVbox
    Write-Host 'WS-OS VM stopped.'
    return
}

if (-not (Test-Path $img)) {
    throw "missing image $img. Build it first ('VMware and VirtualBox image')."
}
if ($Hypervisor -eq 'auto') {
    if ($vmrun -and $vdm) { $Hypervisor = 'vmware' }
    elseif ($vbox) { $Hypervisor = 'virtualbox' }
    else { throw 'Neither VMware Workstation (vmrun.exe) nor VirtualBox (VBoxManage.exe) found.' }
}
if ($Hypervisor -eq 'vmware' -and -not ($vmrun -and $vdm)) { throw 'VMware Workstation not found: vmrun.exe / vmware-vdiskmanager.exe missing.' }
if ($Hypervisor -eq 'virtualbox' -and -not $vbox) { throw 'VirtualBox not found: VBoxManage.exe missing.' }
# An explicit port must be free; the default (0) takes the preferred port or
# the next free one, so a busy 8080 (an LLM server, another dev server) does
# not stop the launch.
function Resolve-Port([int]$Requested, [int]$Preferred, [int]$Span, [string]$Name) {
    if ($Requested -gt 0) {
        if (-not (Test-PortFree $Requested)) { throw "local port $Requested is busy: pick another -$Name" }
        return $Requested
    }
    for ($p = $Preferred; $p -lt $Preferred + $Span; $p++) {
        if (Test-PortFree $p) { return $p }
    }
    throw "no free local port in $Preferred..$($Preferred + $Span - 1) for $Name"
}
$HttpPort = Resolve-Port $HttpPort 8080 20 'HttpPort'
$SshPort = Resolve-Port $SshPort 2222 20 'SshPort'

# Windows OpenSSH refuses a private key readable by other accounts, and files
# under the repository inherit a broad ACL: keep the demo key to the owner.
if (Test-Path $sshKey) {
    & icacls $sshKey /inheritance:r /grant:r "$($env:USERNAME):(R)" | Out-Null
}

# The hypervisor keeps the COM1 log open while the VM runs, and Windows
# PowerShell 5.1 cmdlets (Test-Path, Select-String, Get-Content) fail on that
# file: read it through FileStream with ReadWrite/Delete sharing instead.
function Read-LogText([string]$Path, [ref]$Position) {
    $text = ''
    try {
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        try {
            if ($fs.Length -lt $Position.Value) { $Position.Value = 0 }
            if ($fs.Length -gt $Position.Value) {
                [void]$fs.Seek($Position.Value, [System.IO.SeekOrigin]::Begin)
                $buf = New-Object byte[] ($fs.Length - $Position.Value)
                $n = $fs.Read($buf, 0, $buf.Length)
                $Position.Value += $n
                $text = [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
            }
        } finally { $fs.Close() }
    } catch { }
    return $text
}

# Waits for a complete log line matching a regex; returns the line or $null.
function Wait-LogLine([string]$Path, [string]$Pattern, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $pos = 0
    $tail = ''
    while ((Get-Date) -lt $deadline) {
        $chunk = Read-LogText $Path ([ref]$pos)
        if ($chunk) {
            $tail += $chunk
            $lines = $tail -split "`n"
            $tail = $lines[-1]
            for ($i = 0; $i -lt $lines.Count - 1; $i++) {
                if ($lines[$i] -match $Pattern) { return $lines[$i].Trim() }
            }
        }
        Start-Sleep -Milliseconds 200
    }
    return $null
}

function Write-Banner([string]$Label, [string]$LogPath) {
    Write-Host ''
    Write-Host "WS-OS is up on $Label" -ForegroundColor Green
    Write-Host "  Web      http://127.0.0.1:$HttpPort/"
    Write-Host "  SSH      ssh -i `"$sshKey`" -p $SshPort -o UserKnownHostsFile=`"$knownHosts`" -o StrictHostKeyChecking=accept-new wsos@127.0.0.1"
    Write-Host "  Console  live COM1 output below (log: $LogPath)"
    Write-Host '  Press Ctrl+C to stop the VM.'
    Write-Host ''
}

function Show-Console([string]$LogPath) {
    # Prints the boot log from the beginning, then follows new output.
    $pos = 0
    while ($true) {
        $text = Read-LogText $LogPath ([ref]$pos)
        if ($text) { Write-Host -NoNewline ($text.Replace("`r", '')) }
        Start-Sleep -Milliseconds 200
    }
}

$proxyCode = @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

// User-space TCP forwarder: 127.0.0.1:<local> -> <host>:<remote>.
// Needed for VMware NAT, where per-VM port forwarding requires host admin
// rights; VirtualBox forwards ports itself.
public static class WsosForward
{
    private static readonly List<TcpListener> Listeners = new List<TcpListener>();

    public static void Start(string host, int[] localPorts, int[] remotePorts)
    {
        for (int i = 0; i < localPorts.Length; i++)
        {
            TcpListener listener = new TcpListener(IPAddress.Loopback, localPorts[i]);
            listener.Start();
            Listeners.Add(listener);
            string targetHost = host;
            int targetPort = remotePorts[i];
            Thread t = new Thread(delegate() { AcceptLoop(listener, targetHost, targetPort); });
            t.IsBackground = true;
            t.Start();
        }
    }

    public static void Stop()
    {
        foreach (TcpListener l in Listeners)
        {
            try { l.Stop(); } catch (Exception) { }
        }
        Listeners.Clear();
    }

    private static void AcceptLoop(TcpListener listener, string host, int port)
    {
        while (true)
        {
            TcpClient client;
            try { client = listener.AcceptTcpClient(); }
            catch (Exception) { return; }
            Thread t = new Thread(delegate() { Handle(client, host, port); });
            t.IsBackground = true;
            t.Start();
        }
    }

    private static void Handle(TcpClient client, string host, int port)
    {
        TcpClient remote = null;
        try
        {
            remote = new TcpClient();
            remote.Connect(host, port);
            client.NoDelay = true;
            remote.NoDelay = true;
            TcpClient c = client;
            TcpClient r = remote;
            Thread t = new Thread(delegate() { Pump(c.Client, r.Client); });
            t.IsBackground = true;
            t.Start();
            Pump(remote.Client, client.Client);
            t.Join(1000);
        }
        catch (Exception)
        {
        }
        finally
        {
            try { client.Close(); } catch (Exception) { }
            if (remote != null) { try { remote.Close(); } catch (Exception) { } }
        }
    }

    private static void Pump(Socket from, Socket to)
    {
        byte[] buf = new byte[16384];
        try
        {
            while (true)
            {
                int n = from.Receive(buf);
                if (n <= 0) break;
                to.Send(buf, n, SocketFlags.None);
            }
            try { to.Shutdown(SocketShutdown.Send); } catch (Exception) { }
        }
        catch (Exception)
        {
        }
    }
}
'@

if ($Hypervisor -eq 'vmware') {
    New-Item -ItemType Directory -Force $vmwareDir | Out-Null
    $vmdk = Join-Path $vmwareDir 'wsos-boot.vmdk'
    if (-not (Test-Path $vmdk) -or (Get-Item $vmdk).LastWriteTimeUtc -lt (Get-Item $img).LastWriteTimeUtc) {
        if (Test-Path $vmdk) { Remove-Item -Force $vmdk }
        $sectors = [int64]((Get-Item $img).Length / 512)
        $cyl = [int64]($sectors / 1008)
        $desc = Join-Path $vmwareDir 'wsos-boot-desc.vmdk'
        $text = @"
# Disk DescriptorFile
version=1
encoding="UTF-8"
CID=fffffffe
parentCID=ffffffff
createType="monolithicFlat"

# Extent description
RW $sectors FLAT "$img" 0

# The Disk Data Base
#DDB

ddb.adapterType = "sata"
ddb.geometry.cylinders = "$cyl"
ddb.geometry.heads = "16"
ddb.geometry.sectors = "63"
ddb.virtualHWVersion = "21"
"@
        [IO.File]::WriteAllText($desc, $text, [Text.Encoding]::ASCII)
        & $vdm -q -r $desc -t 0 $vmdk | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "vmware-vdiskmanager failed to convert $img" }
        Remove-Item -Force $desc
    }

    Stop-WsosVmware
    $log = Join-Path $vmwareDir 'com1.log'
    foreach ($f in @($log, (Join-Path $vmwareDir 'wsos.nvram'))) {
        if ([System.IO.File]::Exists($f)) { [System.IO.File]::Delete($f) }
    }
    $vmxText = @"
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "WS-OS"
guestOS = "other-64"
firmware = "efi"
uefi.secureBoot.enabled = "FALSE"
nvram = "wsos.nvram"
memSize = "$MemoryMB"
numvcpus = "1"
cpuid.coresPerSocket = "1"

pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
pciBridge6.present = "TRUE"
pciBridge6.virtualDev = "pcieRootPort"
pciBridge6.functions = "8"
pciBridge7.present = "TRUE"
pciBridge7.virtualDev = "pcieRootPort"
pciBridge7.functions = "8"

svga.present = "TRUE"
vmci0.present = "TRUE"
hpet0.present = "TRUE"
floppy0.present = "FALSE"
usb.present = "FALSE"
sound.present = "FALSE"
ehci.present = "FALSE"

sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.fileName = "wsos-boot.vmdk"
sata0:0.deviceType = "disk"

ethernet0.present = "TRUE"
ethernet0.virtualDev = "e1000e"
ethernet0.connectionType = "nat"
ethernet0.addressType = "generated"
ethernet0.startConnected = "TRUE"

serial0.present = "TRUE"
serial0.fileType = "file"
serial0.fileName = "com1.log"
serial0.tryNoRxLoss = "FALSE"
serial0.yieldOnMsrRead = "TRUE"

tools.syncTime = "FALSE"
mks.enable3d = "FALSE"
vhv.enable = "FALSE"
"@
    [IO.File]::WriteAllText($vmx, ($vmxText -replace "`r`n", "`n"), [Text.Encoding]::ASCII)

    & $vmrun -T ws start $vmx nogui | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'vmrun start failed' }
    try {
        $line = Wait-LogLine $log 'http: listening on \d+\.\d+\.\d+\.\d+:\d+' 60
        if (-not $line) { throw "WS-OS did not start within 60 s: see $log" }
        if ($line -notmatch 'listening on (\d+\.\d+\.\d+\.\d+):') { throw "cannot parse guest IP from: $line" }
        $guestIp = $Matches[1]
        Wait-LogLine $log 'ssh: listening' 10 | Out-Null

        if (-not ('WsosForward' -as [type])) { Add-Type -TypeDefinition $proxyCode -Language CSharp }
        try {
            [WsosForward]::Start($guestIp, [int[]]@($HttpPort, $SshPort), [int[]]@(8080, 22))
        } catch {
            throw "cannot listen on 127.0.0.1:$HttpPort / $SshPort : ports are busy"
        }
        Write-Banner "VMware Workstation (guest $guestIp)" $log
        Show-Console $log
    } finally {
        if ('WsosForward' -as [type]) { try { [WsosForward]::Stop() } catch { } }
        Stop-WsosVmware
    }
} else {
    New-Item -ItemType Directory -Force $vboxDir | Out-Null
    $vdi = Join-Path $vboxDir 'wsos-disk.vdi'
    if (-not (Test-Path $vdi) -or (Get-Item $vdi).LastWriteTimeUtc -lt (Get-Item $img).LastWriteTimeUtc) {
        if (Test-Path $vdi) { Remove-Item -Force $vdi }
        & $vbox convertfromraw $img $vdi --format VDI | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "VBoxManage convertfromraw failed on $img" }
    }

    Stop-WsosVbox
    $existing = & $vbox list vms 2>$null
    if ($existing -and ($existing -match ('"' + [regex]::Escape($vboxName) + '"'))) {
        & $vbox unregistervm $vboxName --delete | Out-Null
    }
    $log = Join-Path $vboxDir 'com1.log'
    if ([System.IO.File]::Exists($log)) { [System.IO.File]::Delete($log) }
    & $vbox createvm --name $vboxName --basefolder $vboxDir --ostype Other_64 --register | Out-Null
    & $vbox modifyvm $vboxName --firmware efi64 --cpus 1 --memory $MemoryMB --paravirt-provider minimal `
        --nic1 nat --nictype1 virtio --cableconnected1 on `
        --natpf1 "http,tcp,127.0.0.1,$HttpPort,10.0.2.15,8080" `
        --natpf1 "ssh,tcp,127.0.0.1,$SshPort,10.0.2.15,22" `
        --uart1 0x3F8 4 --uartmode1 file $log | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'VBoxManage modifyvm failed' }
    & $vbox storagectl $vboxName --name SATA --add sata --controller IntelAhci --portcount 1 --bootable on | Out-Null
    & $vbox storageattach $vboxName --storagectl SATA --port 0 --device 0 --type hdd --medium $vdi | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'VBoxManage storageattach failed' }
    & $vbox startvm $vboxName --type headless | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'VBoxManage startvm failed' }
    try {
        $line = Wait-LogLine $log 'http: listening on \d+\.\d+\.\d+\.\d+:\d+' 60
        if (-not $line) { throw "WS-OS did not start within 60 s: see $log" }
        Wait-LogLine $log 'ssh: listening on port 22' 10 | Out-Null
        Write-Banner 'VirtualBox' $log
        Show-Console $log
    } finally {
        Stop-WsosVbox
    }
}
