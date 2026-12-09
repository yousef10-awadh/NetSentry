param(
    [string]$BaseUrl = "http://127.0.0.1:8080/api/v1"
)

$ErrorActionPreference = "Stop"

# 1. Authenticate with NetSentry
$email = Read-Host "NetSentry Email (e.g. yousefawadh10@gmail.com)"
$secPass = Read-Host "Password" -AsSecureString
$password = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPass)
)

$loginBody = @{ email = $email.Trim(); password = $password } | ConvertTo-Json
$auth = Invoke-RestMethod -Uri "$BaseUrl/auth/login" -Method Post -ContentType "application/json" -Body $loginBody
$headers = @{ Authorization = "Bearer $($auth.access_token)" }

# 2. Collect real Layer-2 MACs from Windows ARP table + local NICs
$macMap = @{}

# Local machine's own IPv4 -> MAC
Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
    $nic = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
    if ($nic -and $nic.MacAddress) {
        $mac = ($nic.MacAddress -replace '-', ':').ToUpper()
        if ($mac -match '^([0-9A-F]{2}:){5}[0-9A-F]{2}$' -and $mac -ne '00:00:00:00:00:00') {
            $macMap[$_.IPAddress] = $mac
        }
    }
}

# Neighbor devices on LAN (ARP cache)
Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
    $_.LinkLayerAddress -and $_.State -notin @('Unreachable', 'Incomplete')
} | ForEach-Object {
    $mac = ($_.LinkLayerAddress -replace '-', ':').ToUpper()
    if ($mac -match '^([0-9A-F]{2}:){5}[0-9A-F]{2}$' -and $mac -notin @('00:00:00:00:00:00', 'FF:FF:FF:FF:FF:FF')) {
        $macMap[$_.IPAddress] = $mac
    }
}

Write-Host "Collected $($macMap.Count) live MAC entries from Windows." -ForegroundColor Cyan

# 3. Sync MACs to all matching NetSentry assets
$networks = Invoke-RestMethod -Uri "$BaseUrl/networks" -Headers $headers
$updated = 0

foreach ($net in $networks) {
    $assets = Invoke-RestMethod -Uri "$BaseUrl/networks/$($net.id)/assets?limit=200" -Headers $headers
    foreach ($asset in $assets) {
        $ip = $asset.ip_address
        if ($macMap.ContainsKey($ip) -and $asset.mac_address -ne $macMap[$ip]) {
            $patchBody = @{ mac_address = $macMap[$ip] } | ConvertTo-Json
            Invoke-RestMethod -Uri "$BaseUrl/assets/$($asset.id)" -Method Patch -Headers $headers -ContentType "application/json" -Body $patchBody | Out-Null
            Write-Host "  Updated $ip -> $($macMap[$ip])" -ForegroundColor Green
            $updated++
        }
    }
}

Write-Host "Done. Updated $updated asset(s). Refresh NetSentry in your browser!" -ForegroundColor Green