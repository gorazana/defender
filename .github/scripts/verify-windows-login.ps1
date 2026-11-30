# Prove the real landlord-only sign-in on a Windows test bench. The workflow
# checks out Defender and Core beside one another before calling this script.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$core = (Resolve-Path -LiteralPath 'core').Path
$defender = (Resolve-Path -LiteralPath 'defender').Path
$work = Join-Path $env:RUNNER_TEMP ('defender-login-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
$cli = Join-Path $work 'gorazana.exe'
Push-Location -LiteralPath $core
try { go build -o $cli ./cmd/gorazana } finally { Pop-Location }

Push-Location -LiteralPath $work
try {
    & $cli testbench init --core $core
    & $cli testbench add $defender
    $app = (Resolve-Path -LiteralPath '.testbench/app').Path
    $env:TESTBENCH_APP = $app
    $env:TESTBENCH_EMAIL = 'smoke@example.test'
    $env:TESTBENCH_PASSWORD = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    Write-Host "::add-mask::$env:TESTBENCH_PASSWORD"
    $env:TENANT_LANDLORD_DOMAINS = '127.0.0.1,localhost'
    $env:APP_PORT = '3000'
    Push-Location -LiteralPath $app
    try {
        $dependencies = go list -deps .
        if ($dependencies -match '^github\.com/gorazana/tenancy(/|$)') { throw 'Landlord-only app imported Tenancy.' }
        npx playwright install chromium
        $env:GORAZANA_TESTBENCH = '1'
        $env:AUTH_SEED_EMAIL = $env:TESTBENCH_EMAIL
        $env:AUTH_SEED_NAME = 'Testbench smoke'
        $env:AUTH_SEED_PASSWORD = $env:TESTBENCH_PASSWORD
        go run . artisan db:seed
        Remove-Item Env:AUTH_SEED_PASSWORD
    } finally { Pop-Location }

    $stdout = Join-Path $work 'serve.log'
    $stderr = Join-Path $work 'serve-errors.log'
    $server = Start-Process -FilePath $cli -ArgumentList 'testbench','serve' -PassThru -NoNewWindow -WorkingDirectory $work -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    try {
        $ready = $false
        for ($i = 0; $i -lt 240; $i++) {
            if ($server.HasExited) { throw "Test bench stopped before sign-in (exit $($server.ExitCode))." }
            try {
                $response = Invoke-WebRequest -Uri 'http://127.0.0.1:3000/login' -TimeoutSec 2
                if ($response.StatusCode -eq 200) { $ready = $true; break }
            } catch {
                # The server builds its assets before it begins accepting requests.
            }
            Start-Sleep -Seconds 1
        }
        if (-not $ready) { throw 'Test bench did not expose the login page.' }
        node (Join-Path $core 'testbench/login-smoke.mjs')
    } finally {
        if (-not $server.HasExited) {
            $server.Kill($true)
            $server.WaitForExit()
        }
    }
    & $cli testbench reset
    if (-not (Test-Path -LiteralPath (Join-Path $defender 'module.json'))) { throw 'Reset removed the Defender checkout.' }
} finally { Pop-Location }
