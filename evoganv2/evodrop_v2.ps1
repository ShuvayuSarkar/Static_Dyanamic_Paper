# EvoGAN-GP v2.0 Easy Launcher
# Run this in PowerShell: .\\run_dropper.ps1

param(
    [string]$Model = "pe_generator_v2.pth",
    [int]$Count = 10,
    [string]$Output = "generated",
    [string]$Device = "cpu"
)

function Test-Command {
    param($Command)
    $null = Get-Command $Command -ErrorAction SilentlyContinue
    return $?
}

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "EvoGAN-GP v2.0 Windows Dropper" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check Python
if (-not (Test-Command "python")) {
    Write-Host "[ERROR] Python not found!" -ForegroundColor Red
    Write-Host "Please install Python 3.10+ from https://www.python.org/downloads/"
    exit 1
}

$pyVersion = python --version 2>&1
Write-Host "[+] $pyVersion"

# Check model file
if (-not (Test-Path $Model)) {
    Write-Host "[ERROR] Model file not found: $Model" -ForegroundColor Red
    Write-Host "Please ensure the model file is in the current directory"
    exit 1
}

Write-Host "[+] Model file found: $Model" -ForegroundColor Green
Write-Host "[+] Configuration:" -ForegroundColor Yellow
Write-Host "    Count: $Count"
Write-Host "    Output: $Output"
Write-Host "    Device: $Device"
Write-Host ""

# Check dependencies
Write-Host "[+] Checking dependencies..." -ForegroundColor Yellow
$deps = @("torch", "numpy")
foreach ($dep in $deps) {
    try {
        $null = python -c "import $dep" 2>&1
        Write-Host "    [✓] $dep" -ForegroundColor Green
    } catch {
        Write-Host "    [✗] $dep - Installing..." -ForegroundColor Red
        pip install $dep
    }
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Starting generation..." -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Run dropper
python .\\dropper_v2_windows.py --model $Model --count $Count --output $Output --device $Device

Write-Host ""
Write-Host "========================================" -ForegroundColor Green
Write-Host "Process complete!" -ForegroundColor Green
Write-Host "Check the '$Output' directory for generated samples" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Green

