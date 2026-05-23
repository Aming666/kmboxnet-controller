<#
kmbox UDP protocol lab helper for Windows PowerShell.

This is the no-Python version of kmbox_udp_lab.py. Use it only with your own
device in an authorized local lab.

Examples:

  .\kmbox_udp_lab.ps1 probe -DeviceHost 192.168.2.188 -Port 32770
  .\kmbox_udp_lab.ps1 move -DeviceHost 192.168.2.188 -Port 32770 -X 10 -Y 0
  .\kmbox_udp_lab.ps1 click -Button left -DeviceHost 192.168.2.188 -Port 32770
  .\kmbox_udp_lab.ps1 button -Button right -State down -DeviceHost 192.168.2.188 -Port 32770
  .\kmbox_udp_lab.ps1 wheel -Delta 1 -DeviceHost 192.168.2.188 -Port 32770
  .\kmbox_udp_lab.ps1 test-field -DeviceHost 192.168.2.188 -Port 32770 -Offset 0x1c -Value 1
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("probe", "move", "button", "click", "wheel", "test-field")]
    [string]$Command = "probe",

    [string]$DeviceHost = "192.168.2.188",
    [int]$Port = 32770,
    [int]$LocalPort = 0,
    [int]$TimeoutMs = 1000,

    [int]$Seq = 1,
    [int]$Nonce = -1,
    [int]$X = 0,
    [int]$Y = 0,
    [ValidateSet("left", "right", "middle", "side1", "side2")]
    [string]$Button = "left",
    [ValidateSet("down", "up")]
    [string]$State = "down",
    [int]$Delta = 0,
    [int]$HoldMs = 50,

    [string]$Offset = "",
    [int]$Value = 0,
    [switch]$Signed
)

$PayloadLen = 72
$Magic = [byte[]](0x32, 0xdc, 0x5c, 0x34)
$CmdMouseMove = [Convert]::ToUInt32("aede7345", 16)
$CmdMouseLeft = [Convert]::ToUInt32("9823ae8d", 16)
$CmdMouseMiddle = [Convert]::ToUInt32("97a3ae8d", 16)
$CmdMouseRight = [Convert]::ToUInt32("238d8212", 16)
$CmdMouseWheel = [Convert]::ToUInt32("ffeead38", 16)

function Set-Bytes {
    param(
        [byte[]]$Buffer,
        [int]$Offset,
        [byte[]]$Bytes
    )
    [Array]::Copy($Bytes, 0, $Buffer, $Offset, $Bytes.Length)
}

function Set-U32LE {
    param(
        [byte[]]$Buffer,
        [int]$Offset,
        [uint32]$Value
    )
    Set-Bytes -Buffer $Buffer -Offset $Offset -Bytes ([BitConverter]::GetBytes($Value))
}

function Set-I32LE {
    param(
        [byte[]]$Buffer,
        [int]$Offset,
        [int]$Value
    )
    Set-Bytes -Buffer $Buffer -Offset $Offset -Bytes ([BitConverter]::GetBytes($Value))
}

function Get-U32LE {
    param([byte[]]$Buffer, [int]$Offset)
    return [BitConverter]::ToUInt32($Buffer, $Offset)
}

function Get-I32LE {
    param([byte[]]$Buffer, [int]$Offset)
    return [BitConverter]::ToInt32($Buffer, $Offset)
}

function Convert-Offset {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) {
        throw "Offset is required for test-field."
    }
    if ($Text.StartsWith("0x", [StringComparison]::OrdinalIgnoreCase)) {
        return [Convert]::ToInt32($Text.Substring(2), 16)
    }
    return [Convert]::ToInt32($Text, 10)
}

function Format-HexDump {
    param([byte[]]$Bytes)
    for ($i = 0; $i -lt $Bytes.Length; $i += 16) {
        $count = [Math]::Min(16, $Bytes.Length - $i)
        $chunk = New-Object byte[] $count
        [Array]::Copy($Bytes, $i, $chunk, 0, $count)
        $hex = ($chunk | ForEach-Object { $_.ToString("x2") }) -join " "
        "{0:x4}  {1}" -f $i, $hex
    }
}

function Format-HexStream {
    param([byte[]]$Bytes)
    return (($Bytes | ForEach-Object { $_.ToString("x2") }) -join "")
}

function New-KmboxPayload {
    param(
        [uint32]$Cmd = $CmdMouseMove,
        [int]$ButtonValue = 0,
        [int]$WheelValue = 0
    )

    $payload = New-Object byte[] $PayloadLen
    Set-Bytes -Buffer $payload -Offset 0x00 -Bytes $Magic

    $nonceValue = $Nonce
    if ($nonceValue -lt 0) {
        $nonceValue = Get-Random -Minimum 1 -Maximum 65536
    }

    Set-U32LE -Buffer $payload -Offset 0x04 -Value ([uint32]$nonceValue)
    Set-U32LE -Buffer $payload -Offset 0x08 -Value ([uint32]$Seq)
    Set-U32LE -Buffer $payload -Offset 0x0c -Value $Cmd
    Set-I32LE -Buffer $payload -Offset 0x10 -Value $ButtonValue
    Set-I32LE -Buffer $payload -Offset 0x14 -Value $X
    Set-I32LE -Buffer $payload -Offset 0x18 -Value $Y
    Set-I32LE -Buffer $payload -Offset 0x1c -Value $WheelValue

    if ($Command -eq "test-field") {
        $fieldOffset = Convert-Offset $Offset
        if ($fieldOffset -lt 0 -or ($fieldOffset + 4) -gt $PayloadLen) {
            throw "Offset must fit inside the 72-byte payload."
        }
        if ($fieldOffset -in @(0x00, 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x1c)) {
            throw "Refusing to overwrite a known core field."
        }
        if ($Signed) {
            Set-I32LE -Buffer $payload -Offset $fieldOffset -Value $Value
        }
        else {
            Set-U32LE -Buffer $payload -Offset $fieldOffset -Value ([uint32]$Value)
        }
    }

    return $payload
}

function Get-ButtonMask {
    param([string]$Name)
    switch ($Name) {
        "left" { return 0x01 }
        "right" { return 0x02 }
        "middle" { return 0x04 }
        "side1" { return 0x08 }
        "side2" { return 0x10 }
    }
}

function Get-ButtonCommand {
    param([string]$Name)
    switch ($Name) {
        "left" { return $CmdMouseLeft }
        "right" { return $CmdMouseRight }
        "middle" { return $CmdMouseMiddle }
        default { return $CmdMouseWheel }
    }
}

function Send-UdpPayload {
    param([byte[]]$Payload)

    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        if ($LocalPort -gt 0) {
            $udp.Client.Bind([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, $LocalPort))
        }

        $udp.Client.ReceiveTimeout = $TimeoutMs
        [void]$udp.Send($Payload, $Payload.Length, $DeviceHost, $Port)

        $remote = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
        try {
            $response = $udp.Receive([ref]$remote)
            return @{ Response = $response; Remote = $remote }
        }
        catch [System.Net.Sockets.SocketException] {
            return @{ Response = $null; Remote = $null }
        }
    }
    finally {
        $udp.Close()
    }
}

function Invoke-OnePayload {
    param([byte[]]$Payload)

    $result = Send-UdpPayload -Payload $Payload

    Write-Host "SEND payload:"
    Format-HexDump $Payload | ForEach-Object { Write-Host $_ }
    Write-Host ("SEND parsed: nonce={0} seq={1} cmd=0x{2:x8} button={3} x={4} y={5} wheel={6}" -f (Get-U32LE $Payload 0x04), (Get-U32LE $Payload 0x08), (Get-U32LE $Payload 0x0c), (Get-I32LE $Payload 0x10), (Get-I32LE $Payload 0x14), (Get-I32LE $Payload 0x18), (Get-I32LE $Payload 0x1c))
    Write-Host ("SEND hex-stream: {0}" -f (Format-HexStream $Payload))

    if ($null -eq $result.Response) {
        Write-Host ""
        Write-Host "RECV: no response before timeout"
        return 1
    }

    Write-Host ""
    Write-Host ("RECV from {0}:{1} ({2} bytes):" -f $result.Remote.Address, $result.Remote.Port, $result.Response.Length)
    Format-HexDump $result.Response | ForEach-Object { Write-Host $_ }

    if ($result.Response.Length -ge 72 -and (Format-HexStream $result.Response[0..3]) -eq "32dc5c34") {
        Write-Host ("RECV parsed: nonce={0} seq={1} cmd=0x{2:x8} button={3} x={4} y={5} wheel={6}" -f (Get-U32LE $result.Response 0x04), (Get-U32LE $result.Response 0x08), (Get-U32LE $result.Response 0x0c), (Get-I32LE $result.Response 0x10), (Get-I32LE $result.Response 0x14), (Get-I32LE $result.Response 0x18), (Get-I32LE $result.Response 0x1c))
    }
    else {
        Write-Host "RECV parsed: not a recognized 72-byte kmbox payload"
    }
    Write-Host ("RECV hex-stream: {0}" -f (Format-HexStream $result.Response))
    return 0
}

if ($Command -eq "button") {
    $buttonValue = 0
    if ($State -eq "down") {
        $buttonValue = Get-ButtonMask $Button
    }
    $payload = New-KmboxPayload -Cmd (Get-ButtonCommand $Button) -ButtonValue $buttonValue
    exit (Invoke-OnePayload -Payload $payload)
}
elseif ($Command -eq "click") {
    $payload = New-KmboxPayload -Cmd (Get-ButtonCommand $Button) -ButtonValue (Get-ButtonMask $Button)
    [void](Invoke-OnePayload -Payload $payload)
    Start-Sleep -Milliseconds $HoldMs
    $Seq = $Seq + 1
    $payload = New-KmboxPayload -Cmd (Get-ButtonCommand $Button) -ButtonValue 0
    exit (Invoke-OnePayload -Payload $payload)
}
elseif ($Command -eq "wheel") {
    $payload = New-KmboxPayload -Cmd $CmdMouseWheel -WheelValue $Delta
    exit (Invoke-OnePayload -Payload $payload)
}
else {
    $payload = New-KmboxPayload
    exit (Invoke-OnePayload -Payload $payload)
}
