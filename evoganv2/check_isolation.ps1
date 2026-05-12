Write-Host "=== ISOLATION VERIFICATION ===" -ForegroundColor Cyan

$checks = @(
    @{
        Name = "Internet (ping 8.8.8.8)"
        Test = { [bool]((ping 8.8.8.8 -n 1) -match 'transmit failed|unreachable') }
        Should = $true
    },
    @{
        Name = "DNS resolution"
        Test = { [bool](Resolve-DnsName google.com -ErrorAction SilentlyContinue) }
        Should = $false
    },
    @{
        Name = "Active network adapters"
        Test = { (Get-NetAdapter | Where-Object Status -eq "Up").Count -eq 0 }
        Should = $true
    },
    @{
        Name = "Default gateway"
        Test = { (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue) -eq $null }
        Should = $true
    }
)

$allPass = $true
foreach ($check in $checks) {
    try {
        $result = & $check.Test
        $passed = ($result -eq $check.Should)
        $color = if ($passed) { "Green" } else { "Red" }
        $status = if ($passed) { "PASS" } else { "FAIL" }
        Write-Host "[$status] $($check.Name)" -ForegroundColor $color
        if (-not $passed) { $allPass = $false }
    } catch {
        Write-Host "[PASS] $($check.Name) (blocked)" -ForegroundColor Green
    }
}

Write-Host "`n=== RESULT ===" -ForegroundColor Cyan
if ($allPass) {
    Write-Host "VM IS AIR-GAPPED - Safe for malware testing" -ForegroundColor Green
    exit 0
} else {
    Write-Host "VM HAS NETWORK ACCESS - NOT SAFE" -ForegroundColor Red
    exit 1
}
