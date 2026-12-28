param(
	[int]$Port = 18080,
	[int]$UiPort = 15174,
	[string]$Spec = '',
	[switch]$WithUI
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Python = Join-Path $RepoRoot 'backend\.venv\Scripts\python.exe'
$TempDataDir = Join-Path ([System.IO.Path]::GetTempPath()) ("aegis-test-" + [guid]::NewGuid().ToString('N').Substring(0, 12))
New-Item -ItemType Directory -Path $TempDataDir -Force | Out-Null

$DbPath = (Join-Path $TempDataDir 'webui.db') -replace '\\', '/'
$Secret = -join ((1..48) | ForEach-Object { '{0:x}' -f (Get-Random -Minimum 0 -Maximum 16) })

$env:DATA_DIR = $TempDataDir
$env:DATABASE_URL = "sqlite:///$DbPath"
$env:DATABASE_MIGRATION_URL = "sqlite:///$DbPath"
$env:ENABLE_DB_MIGRATIONS = 'true'
$env:WEBUI_AUTH = 'true'
$env:WEBUI_SECRET_KEY = $Secret
$env:AEGIS_LOCAL_DEMO = 'false'
$env:OFFLINE_MODE = 'true'
$env:HF_HUB_OFFLINE = '1'
$env:TRANSFORMERS_OFFLINE = '1'
$env:PYTHONUNBUFFERED = '1'
$env:CORS_ALLOW_ORIGIN = "http://127.0.0.1:$UiPort"
$env:AEGIS_TEST_BASE_URL = "http://127.0.0.1:$Port"
$env:AEGIS_BACKEND_URL = "http://127.0.0.1:$Port"
if ($WithUI) {
	$env:AEGIS_TEST_UI_URL = "http://127.0.0.1:$UiPort"
} else {
	Remove-Item Env:AEGIS_TEST_UI_URL -ErrorAction SilentlyContinue
}

$StdoutLog = Join-Path $TempDataDir 'uvicorn.out.log'
$StderrLog = Join-Path $TempDataDir 'uvicorn.err.log'
$UiOutLog = Join-Path $TempDataDir 'vite.out.log'
$UiErrLog = Join-Path $TempDataDir 'vite.err.log'
$Proc = $null
$UiProc = $null

try {
	Write-Host "[aegis-test] Temp DATA_DIR: $TempDataDir"
	Write-Host "[aegis-test] Starting backend on 127.0.0.1:$Port ..."
	$BackendDir = Join-Path $RepoRoot 'backend'
	$Proc = Start-Process -FilePath $Python `
		-ArgumentList @('-m', 'uvicorn', 'open_webui.main:app', '--host', '127.0.0.1', '--port', "$Port") `
		-WorkingDirectory $BackendDir `
		-RedirectStandardOutput $StdoutLog `
		-RedirectStandardError $StderrLog `
		-PassThru `
		-NoNewWindow

	$Ready = $false
	for ($i = 0; $i -lt 90; $i++) {
		if ($Proc.HasExited) {
			if (Test-Path $StderrLog) { Get-Content $StderrLog -Tail 40 }
			throw 'Backend failed to start.'
		}
		try {
			$res = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/health" -UseBasicParsing -TimeoutSec 2
			if ($res.StatusCode -eq 200) {
				$Ready = $true
				break
			}
		} catch {
			Start-Sleep -Seconds 1
		}
	}
	if (-not $Ready) {
		if (Test-Path $StderrLog) { Get-Content $StderrLog -Tail 40 }
		throw "Backend did not become ready on port $Port within 90s."
	}

	if ($WithUI) {
		Write-Host "[aegis-test] Starting aegis-console Vite proxy on 127.0.0.1:$UiPort ..."
		$ConsoleDir = Join-Path $RepoRoot 'aegis-console'
		$ViteBin = Join-Path $ConsoleDir 'node_modules\vite\bin\vite.js'
		$UiProc = Start-Process -FilePath 'node' `
			-ArgumentList @("`"$ViteBin`"", '--host', '127.0.0.1', '--port', "$UiPort", '--strictPort') `
			-WorkingDirectory $ConsoleDir `
			-RedirectStandardOutput $UiOutLog `
			-RedirectStandardError $UiErrLog `
			-PassThru `
			-NoNewWindow

		$UiReady = $false
		for ($i = 0; $i -lt 45; $i++) {
			if ($UiProc.HasExited) {
				if (Test-Path $UiErrLog) { Get-Content $UiErrLog -Tail 30 }
				throw 'Vite UI failed to start.'
			}
			try {
				$ures = Invoke-WebRequest -Uri "http://127.0.0.1:$UiPort/" -UseBasicParsing -TimeoutSec 2
				if ($ures.StatusCode -eq 200) {
					$UiReady = $true
					break
				}
			} catch {
				Start-Sleep -Seconds 1
			}
		}
		if (-not $UiReady) {
			if (Test-Path $UiErrLog) { Get-Content $UiErrLog -Tail 30 }
			throw "Vite UI did not become ready on port $UiPort within 45s."
		}
	}

	Write-Host "[aegis-test] Running Playwright tests..."
	Push-Location $RepoRoot
	try {
		$pwArgs = @('playwright', 'test', '-c', 'tests/aegis/playwright.config.ts')
		if ($Spec) { $pwArgs += $Spec }
		& npx @pwArgs
		$ExitCode = $LASTEXITCODE
	} finally {
		Pop-Location
	}
	if ($ExitCode -ne 0) {
		throw "Playwright failed with exit code $ExitCode"
	}
	Write-Host "[aegis-test] Playwright passed cleanly."
} finally {
	if ($UiProc -and -not $UiProc.HasExited) {
		Stop-Process -Id $UiProc.Id -Force -ErrorAction SilentlyContinue
	}
	if ($Proc -and -not $Proc.HasExited) {
		Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
	}
	Start-Sleep -Milliseconds 500
	if (Test-Path $TempDataDir) {
		Remove-Item -Path $TempDataDir -Recurse -Force -ErrorAction SilentlyContinue
	}
}
