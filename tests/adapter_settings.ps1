# Requires an elevated PowerShell. This test creates/removes one Wintun adapter.
# It never enables/disables bindings on pre-existing adapters.
[CmdletBinding()]
param(
    [string]$Executable = '',
    [string]$Proxy = '192.168.219.144:10826',
    [switch]$IPv6
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if (-not $Executable) { $Executable = Join-Path $root 'build\vs2026\Release\wintun-socks.exe' }
$Executable = (Resolve-Path $Executable).Path
$silent = [IO.Path]::GetFileNameWithoutExtension($Executable) -eq 'wintun-socksw'
# Имя должно совпадать с приложением; существующий адаптер не затрагиваем.
$authority = $Proxy -replace '^socks5://', ''
if ($authority -notmatch '^([^:]+):([0-9]+)$') { throw 'Proxy must be IPv4-or-hostname:port' }
$hostAlias = -join @([Text.Encoding]::UTF8.GetBytes($Matches[1]) | Select-Object -First 100 | ForEach-Object {
    if ($_ -ge 48 -and $_ -le 57 -or $_ -ge 65 -and $_ -le 90 -or $_ -ge 97 -and $_ -le 122 -or $_ -eq 45) {
        [char]$_
    } else { '_' }
})
$adapterName = $hostAlias.ToLowerInvariant() + '_' + ([uint16]$Matches[2]).ToString()
# Без авторизации CRC32 для включённого IPv6 считается от байтов 00 00 01.
if ($IPv6) { $adapterName += '_8846E984' }
if (Get-NetAdapter -Name $adapterName -IncludeHidden -ErrorAction SilentlyContinue) {
    throw "Adapter already exists: $adapterName"
}
function Get-ExistingSettings {
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        try {
            $bindings = @(Get-NetAdapterBinding -Name '*' -IncludeHidden -AllBindings |
                ForEach-Object { $_.InstanceID + '=' + $_.Enabled } | Sort-Object)
            $netbios = @(Get-CimInstance Win32_NetworkAdapterConfiguration |
                ForEach-Object { $_.SettingID + '=' + $_.TcpipNetbiosOptions } | Sort-Object)
            $dns = @(Get-DnsClient | ForEach-Object {
                [string]$_.InterfaceIndex + '=' + $_.RegisterThisConnectionsAddress + '/' + $_.UseSuffixWhenRegistering
            } | Sort-Object)
            return [pscustomobject]@{ Bindings=$bindings; Netbios=$netbios; Dns=$dns }
        } catch {
            # PnP deletion is asynchronous; the provider can briefly see a
            # registry key marked for deletion even after Get-NetAdapter is empty.
            if ($_.FullyQualifiedErrorId -notlike '*1018*' -or [DateTime]::UtcNow -ge $deadline) { throw }
            Start-Sleep -Milliseconds 200
        }
    } while ($true)
}
function Get-NetworkListKeys {
    $base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList'
    @('Profiles','Signatures\Unmanaged','Signatures\Managed') | ForEach-Object {
        $branch = $_
        @(Get-ChildItem (Join-Path $base $branch) -ErrorAction SilentlyContinue) | ForEach-Object {
            $properties = Get-ItemProperty $_.PSPath
            $branch + '\' + $_.PSChildName + '=' + $properties.ProfileGuid
        }
    } | Sort-Object
}
$before = Get-ExistingSettings
$networkListBefore = @(Get-NetworkListKeys)
$stdout = Join-Path $root 'build\adapter-settings-test.log'
$stderr = Join-Path $root 'build\adapter-settings-test.err'
$arguments = @($Proxy,'--run-seconds','30')
if ($IPv6) { $arguments += '--ipv6' }
$p = Start-Process -FilePath $Executable -ArgumentList $arguments -WorkingDirectory $root `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
# Cache the handle so Windows PowerShell can retrieve ExitCode after waiting.
$processHandle = $p.Handle
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    $ready = $false
    do {
        if ($p.HasExited) { throw 'Application exited before adapter configuration completed' }
        if ($silent) {
            # No diagnostic output in the Windows-subsystem executable. Routes
            # Routes appear after required IP/session setup; this fixture verifies
            # optional hardening independently instead of relying on app readbacks.
            $ready = @(Get-NetRoute -InterfaceAlias $adapterName -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -eq 1
            if ($ready -and $IPv6) {
                $ready = @(Get-NetRoute -InterfaceAlias $adapterName -DestinationPrefix '::/0' -ErrorAction SilentlyContinue).Count -eq 1
            }
        } else {
            $ready = (Test-Path $stdout) -and
                [bool](Select-String -Path $stdout -Pattern '^Low-priority default:' -Quiet)
        }
        if (-not $ready) { Start-Sleep -Milliseconds 100 }
    } while (-not $ready -and [DateTime]::UtcNow -lt $deadline)
    if (-not $ready) { throw 'Timed out waiting for adapter configuration' }
    $a = Get-NetAdapter -Name $adapterName
    $bindings = @(Get-NetAdapterBinding -Name $adapterName -AllBindings)
    $enabled = @($bindings | Where-Object Enabled)
    $bindings | Select-Object ComponentID,Enabled | Sort-Object ComponentID | Format-Table -AutoSize
    $expected = @('ms_tcpip')
    if ($IPv6) { $expected += 'ms_tcpip6' }
    if (@(Compare-Object $expected @($enabled.ComponentID)).Count) {
        throw 'Unexpected enabled binding: only the requested IP protocols should be enabled'
    }
    $configuration = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter ("InterfaceIndex = " + $a.ifIndex))
    if ($configuration.Count -ne 1 -or $configuration[0].SettingID -ne $a.InterfaceGuid -or
        $configuration[0].TcpipNetbiosOptions -ne 2) { throw 'NetBIOS disabling was not confirmed' }
    $dns = Get-DnsClient -InterfaceIndex $a.ifIndex
    if ($dns.RegisterThisConnectionsAddress -or $dns.UseSuffixWhenRegistering) {
        throw 'DNS registration was not disabled'
    }
    $ip = Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4
    $ip | Select-Object InterfaceIndex,NlMtu,Dhcp,Forwarding,Advertising,RouterDiscovery,WeakHostSend,WeakHostReceive |
        Format-List
    if ($ip.NlMtu -ne 9000) { throw 'Wintun IPv4 MTU must be 9000' }
    if ($ip.Dhcp -ne 'Disabled' -or $ip.Forwarding -ne 'Disabled' -or $ip.Advertising -ne 'Disabled' -or
        $ip.RouterDiscovery -ne 'Disabled' -or $ip.WeakHostSend -ne 'Disabled' -or $ip.WeakHostReceive -ne 'Disabled') {
        throw 'Unexpected IPv4 interface settings'
    }
    $address = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4)
    if ($address.Count -ne 1 -or -not $address[0].SkipAsSource -or $address[0].PrefixLength -ne 32) {
        throw 'Wintun must have one IPv4 address requiring explicit source binding (SkipAsSource=True) with a /32 prefix'
    }
    $hostRoute4 = @(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix ($address[0].IPAddress + '/32') -ErrorAction SilentlyContinue)
    $pool4 = [Net.IPAddress]::Parse($address[0].IPAddress).GetAddressBytes()
    $pool4[3] = 0
    $poolRoute4 = @(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix ([Net.IPAddress]::new($pool4).ToString() + '/24') -ErrorAction SilentlyContinue)
    if ($hostRoute4.Count -ne 1 -or $poolRoute4.Count) {
        throw 'Wintun must have its own IPv4 host route, not a connected route to the address-selection /24 pool'
    }
    if ($IPv6) {
        $ip6 = Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv6
        if ($ip6.NlMtu -ne 9000) { throw 'Wintun IPv6 MTU must be 9000' }
        if ($ip6.Forwarding -ne 'Disabled' -or $ip6.Advertising -ne 'Disabled' -or
            $ip6.RouterDiscovery -ne 'Disabled' -or $ip6.WeakHostSend -ne 'Disabled' -or $ip6.WeakHostReceive -ne 'Disabled') {
            throw 'Unexpected IPv6 interface settings'
        }
        $address6 = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 | Where-Object IPAddress -Like 'fd*')
        if ($address6.Count -ne 1 -or -not $address6[0].SkipAsSource -or $address6[0].PrefixLength -ne 128 -or $address6[0].AddressState -ne 'Preferred') {
            throw 'Wintun must have one preferred ULA IPv6 address requiring explicit source binding (SkipAsSource=True) with /128 prefix'
        }
        $hostRoute6 = @(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix ($address6[0].IPAddress + '/128') -ErrorAction SilentlyContinue)
        $pool6 = [Net.IPAddress]::Parse($address6[0].IPAddress).GetAddressBytes()
        for ($i = 8; $i -lt 16; ++$i) { $pool6[$i] = 0 }
        $poolRoute6 = @(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix ([Net.IPAddress]::new($pool6).ToString() + '/64') -ErrorAction SilentlyContinue)
        if ($hostRoute6.Count -ne 1 -or $poolRoute6.Count) {
            throw 'Wintun must have its own IPv6 host route, not a connected route to the address-selection /64 pool'
        }
        $default6 = @(Get-NetRoute -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -DestinationPrefix '::/0')
        if ($default6.Count -ne 1 -or $default6[0].NextHop -ne '::' -or $default6[0].RouteMetric -lt 5000 -or $ip6.InterfaceMetric -lt 5000) {
            throw 'Low-priority on-link IPv6 default route is missing'
        }
        $address6 | Select-Object IPAddress,PrefixLength,SkipAsSource,AddressState | Format-Table
        '[PASS] Independent IPv6 inspection: ULA /128, explicit source binding required, low-priority ::/0, IPv4/IPv6 bindings only'
    }
    '[PASS] Independent inspection: requested IP bindings only, NetBIOS=2, DNS registration disabled'
} finally {
    if (-not $p.WaitForExit(90000)) { throw 'Application did not stop normally; inspect the process before rerunning' }
    # Refresh the process object before retrieving the exit code in Windows PowerShell.
    $p.Refresh()
    Get-Content $stdout
    if ((Test-Path $stderr) -and (Get-Item $stderr).Length) { Get-Content $stderr }
}
if ($p.ExitCode -ne 0) { throw "Application exit code: $($p.ExitCode)" }
if ($silent -and ((Get-Item $stdout).Length -or (Get-Item $stderr).Length)) {
    throw 'Windowless executable must not write stdout or stderr'
}
$cleanupDeadline = [DateTime]::UtcNow.AddSeconds(15)
do {
    $remainingAdapter = Get-NetAdapter -Name $adapterName -IncludeHidden -ErrorAction SilentlyContinue
    if ($remainingAdapter) { Start-Sleep -Milliseconds 100 }
} while ($remainingAdapter -and [DateTime]::UtcNow -lt $cleanupDeadline)
if ($remainingAdapter) { throw 'Temporary adapter was not removed' }
$after = Get-ExistingSettings
foreach ($property in 'Bindings','Netbios','Dns') {
    $difference = @(Compare-Object $before.$property $after.$property)
    if ($difference.Count) {
        $difference | Format-Table -AutoSize
        throw "Pre-existing adapter settings changed: $property"
    }
}
'[PASS] Temporary adapter removed; bindings, NetBIOS and DNS registration on existing adapters unchanged'
$networkListAfter = @(Get-NetworkListKeys)
$difference = @(Compare-Object $networkListBefore $networkListAfter)
if ($difference.Count) {
    $difference | Format-Table -AutoSize
    throw 'NetworkList Profiles/Signatures keys changed; possible profile cleanup failure or external network change'
}
'[PASS] NetworkList Profiles and Managed/Unmanaged signature keys match the pre-launch snapshot'
