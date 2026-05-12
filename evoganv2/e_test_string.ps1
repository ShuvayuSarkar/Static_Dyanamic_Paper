# Create a known-bad file (EICAR test string)
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
Set-Content -Path "C:\evasion_test\eicar.com" -Value $eicar -NoNewline

# Scan it
& "C:\Program Files\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File "C:\evasion_test\eicar.com"
