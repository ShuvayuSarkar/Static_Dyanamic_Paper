param([string]$Path = "C:\Users\MalwareISO\Documents\2026_01_24_12_33_Test\evasion_test")

$defender = "C:\Program Files\Windows Defender\MpCmdRun.exe"
$results = @()
$files = Get-ChildItem $Path -Filter "*.exe"

Write-Host "[+] Found $($files.Count) files to scan"

foreach ($file in $files){
	Write-Host "Scanning: $($file.Name)..." -NoNewline

	try{
		$output = & "$defender" -Scan -ScanType 3 -File $file.FullName 2>&1
		$isThreat = $outpur -match "Threat|found|Detected|malware"

		if ($isThreat){
			Write-Host " DETECTED" -ForegroundColor Red
		} else {
			Write-Host " CLEAN" -ForegroundColor Green
		}

		$results += [PSCustomObject]@{
			FileName = $file.Name
			Detected = [bool]$isThreat
			Size = $file.Length
		}
	} catch {
		Write-Host " ERROR" -ForegroundColor Yellow
	}
}

$csv = "$Path\scan_results.csv"
$results | Export-Csv $csv -NoTypeInformation

Write-Host "`n[+] Done! Results: $csv"
Write-Host "Detection rate: $($results.Where({$_.Detected}).Count) / $($results.Count)"