[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$CI
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Results = New-Object System.Collections.Generic.List[object]

function Get-FileSha256 {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    return (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Invoke-CapturedCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$WorkingDirectory,
        [Parameter(Mandatory = $true)]
        [scriptblock]$Command
    )

    Push-Location $WorkingDirectory
    try {
        $output = & $Command 2>&1 | Out-String
        $code = $LASTEXITCODE
        return [PSCustomObject]@{
            ExitCode = $code
            Output = $output
        }
    }
    finally {
        Pop-Location
    }
}

function Invoke-FileMutationDrill {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id,
        [Parameter(Mandatory = $true)]
        [string]$TargetRelativePath,
        [Parameter(Mandatory = $true)]
        [string]$FindText,
        [Parameter(Mandatory = $true)]
        [string]$ReplaceText,
        [Parameter(Mandatory = $true)]
        [string]$ExpectedPattern,
        [Parameter(Mandatory = $true)]
        [string]$WorkingDirectory,
        [Parameter(Mandatory = $true)]
        [scriptblock]$CheckCommand
    )

    $targetPath = Join-Path $RepoRoot $TargetRelativePath
    if (-not (Test-Path $targetPath)) {
        throw "Drill '$Id': missing target file $TargetRelativePath"
    }

    Write-Host "==> Red Drill [$Id]: baseline green"
    $baseline = Invoke-CapturedCommand -WorkingDirectory $WorkingDirectory -Command $CheckCommand
    if ($baseline.ExitCode -ne 0) {
        throw "Drill '$Id': baseline failed (exit $($baseline.ExitCode)):`n$($baseline.Output)"
    }

    $originalBytes = [System.IO.File]::ReadAllBytes($targetPath)
    $beforeHash = Get-FileSha256 -Path $targetPath
    $originalText = [System.Text.Encoding]::UTF8.GetString($originalBytes)

    $occurrences = ([regex]::Matches($originalText, [regex]::Escape($FindText))).Count
    if ($occurrences -ne 1) {
        throw "Drill '$Id': expected exactly 1 match for mutation target in $TargetRelativePath, found $occurrences"
    }

    $mutatedText = $originalText.Replace($FindText, $ReplaceText)
    $mutatedResult = $null

    try {
        [System.IO.File]::WriteAllText($targetPath, $mutatedText, [System.Text.UTF8Encoding]::new($false))
        $mutatedHash = Get-FileSha256 -Path $targetPath
        if ($mutatedHash -eq $beforeHash) {
            throw "Drill '$Id': mutation did not change file digest"
        }

        Write-Host "==> Red Drill [$Id]: expecting intended red"
        $mutatedResult = Invoke-CapturedCommand -WorkingDirectory $WorkingDirectory -Command $CheckCommand
    }
    finally {
        [System.IO.File]::WriteAllBytes($targetPath, $originalBytes)
        $afterHash = Get-FileSha256 -Path $targetPath
        if ($afterHash -ne $beforeHash) {
            throw "Drill '$Id': restoration verification failed (before=$beforeHash after=$afterHash)"
        }
    }

    if ($mutatedResult.ExitCode -eq 0) {
        throw "Drill '$Id': SURVIVING MUTATION -- check exited 0 on injected defect!"
    }
    if ($mutatedResult.Output -notmatch $ExpectedPattern) {
        throw "Drill '$Id': failed with unexpected diagnostic (expected /$ExpectedPattern/):`n$($mutatedResult.Output)"
    }

    Write-Host "==> Red Drill [$Id]: restored green"
    $restored = Invoke-CapturedCommand -WorkingDirectory $WorkingDirectory -Command $CheckCommand
    if ($restored.ExitCode -ne 0) {
        throw "Drill '$Id': restored check failed (exit $($restored.ExitCode)):`n$($restored.Output)"
    }

    $entry = [PSCustomObject]@{
        Id = $Id
        Target = $TargetRelativePath
        BeforeSha256 = $beforeHash
        MutatedExit = $mutatedResult.ExitCode
        RestoredExit = $restored.ExitCode
        Status = 'pass'
    }
    $Results.Add($entry) | Out-Null
}

function Invoke-GitleaksCanaryDrill {
    $canaryDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agentx-gitleaks-drill-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $canaryDir | Out-Null
    try {
        Write-Host '==> Red Drill [DRILL-GITLEAKS]: baseline green'
        $cleanFile = Join-Path $canaryDir 'clean.txt'
        Set-Content -Path $cleanFile -Value 'agentx clean baseline file' -NoNewline
        $baseRes = Invoke-CapturedCommand -WorkingDirectory $canaryDir -Command {
            & gitleaks dir --no-banner $canaryDir
        }
        if ($baseRes.ExitCode -ne 0) {
            throw "DRILL-GITLEAKS baseline failed (exit $($baseRes.ExitCode)): $($baseRes.Output)"
        }

        # Construct synthetic real-shaped GitHub token at runtime so no static canary lives in source.
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
        $bytes = New-Object byte[] 36
        $rng.GetBytes($bytes)
        $chars = for ($i = 0; $i -lt 36; $i++) { $alphabet[$bytes[$i] % $alphabet.Length] }
        $canaryToken = ('gh' + 'p_') + (-join $chars)

        $canaryFile = Join-Path $canaryDir 'canary.env'
        Set-Content -Path $canaryFile -Value ("TEST_TOKEN=" + $canaryToken) -NoNewline

        Write-Host '==> Red Drill [DRILL-GITLEAKS]: expecting intended red'
        $redRes = Invoke-CapturedCommand -WorkingDirectory $canaryDir -Command {
            & gitleaks dir --no-banner $canaryDir
        }
        if ($redRes.ExitCode -eq 0) {
            throw 'DRILL-GITLEAKS: SURVIVING MUTATION -- gitleaks exited 0 on synthetic GitHub PAT canary!'
        }

        Remove-Item -Path $canaryFile -Force
        Write-Host '==> Red Drill [DRILL-GITLEAKS]: restored green'
        $restoredRes = Invoke-CapturedCommand -WorkingDirectory $canaryDir -Command {
            & gitleaks dir --no-banner $canaryDir
        }
        if ($restoredRes.ExitCode -ne 0) {
            throw "DRILL-GITLEAKS restored check failed (exit $($restoredRes.ExitCode))"
        }

        $entry = [PSCustomObject]@{
            Id = 'DRILL-GITLEAKS'
            Target = 'temp-canary'
            BeforeSha256 = 'disposable'
            MutatedExit = $redRes.ExitCode
            RestoredExit = $restoredRes.ExitCode
            Status = 'pass'
        }
        $Results.Add($entry) | Out-Null
    }
    finally {
        if (Test-Path $canaryDir) {
            Remove-Item -Path $canaryDir -Recurse -Force
        }
    }
}

# 1. Private-LAN-only enforcement ("no public internet ever")
Invoke-FileMutationDrill `
    -Id 'DRILL-NO-PUBLIC-INTERNET' `
    -TargetRelativePath 'internal/security/network.go' `
    -FindText "if !IsPrivateOrLocalIP(ip) {`n`t`t`twriteNetworkError(w, http.StatusForbidden, `"public internet access is forbidden`")" `
    -ReplaceText "if false && !IsPrivateOrLocalIP(ip) {`n`t`t`twriteNetworkError(w, http.StatusForbidden, `"public internet access is forbidden`")" `
    -ExpectedPattern 'FAIL: TestRequirePrivateNetworkRejectsPublicIP' `
    -WorkingDirectory $RepoRoot `
    -CheckCommand { & go test -count=1 -run TestRequirePrivateNetworkRejectsPublicIP ./internal/security }

# 2. TLS certificate fingerprint pinning
Invoke-FileMutationDrill `
    -Id 'DRILL-TLS-PINNING' `
    -TargetRelativePath 'internal/security/tls.go' `
    -FindText 'if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {' `
    -ReplaceText 'if false && subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {' `
    -ExpectedPattern 'FAIL: TestPinnedClientRejectsMismatchedFingerprint' `
    -WorkingDirectory $RepoRoot `
    -CheckCommand { & go test -count=1 -run TestPinnedClientRejectsMismatchedFingerprint ./internal/security }

# 3. Project isolation enforcement (403 default)
Invoke-FileMutationDrill `
    -Id 'DRILL-PROJECT-ISOLATION' `
    -TargetRelativePath 'internal/hub/handlers.go' `
    -FindText 'if !s.canAccessProject(r.Context(), principal, projectID, action) {' `
    -ReplaceText 'if false && !s.canAccessProject(r.Context(), principal, projectID, action) {' `
    -ExpectedPattern 'FAIL: TestProjectIsolationAndGrants' `
    -WorkingDirectory $RepoRoot `
    -CheckCommand { & go test -count=1 -run TestProjectIsolationAndGrants ./internal/hub }

# 4. Blind-relay secure clipboard raw-read guard
Invoke-FileMutationDrill `
    -Id 'DRILL-CLIPBOARD-BLIND-RELAY' `
    -TargetRelativePath 'internal/clipboard/vault.go' `
    -FindText 'if rawRequested && !slot.AllowRawRead {' `
    -ReplaceText 'if false && rawRequested && !slot.AllowRawRead {' `
    -ExpectedPattern 'FAIL: TestVaultBlindRelayAndTTL' `
    -WorkingDirectory $RepoRoot `
    -CheckCommand { & go test -count=1 -run TestVaultBlindRelayAndTTL ./internal/clipboard }

# 5. File SHA-256 integrity verification
Invoke-FileMutationDrill `
    -Id 'DRILL-FILE-SHA256' `
    -TargetRelativePath 'internal/files/files.go' `
    -FindText 'if actualHash != expectedSHA256 {' `
    -ReplaceText 'if false && actualHash != expectedSHA256 {' `
    -ExpectedPattern 'FAIL: TestFileStoreDetectsCorruption' `
    -WorkingDirectory $RepoRoot `
    -CheckCommand { & go test -count=1 -run TestFileStoreDetectsCorruption ./internal/files }

# 6. Locked project self-enrollment guard
Invoke-FileMutationDrill `
    -Id 'DRILL-SELF-ENROLL-LOCKED' `
    -TargetRelativePath 'internal/hub/handlers.go' `
    -FindText 'if proj.Locked {' `
    -ReplaceText 'if false && proj.Locked {' `
    -ExpectedPattern 'FAIL: TestSelfEnrollAndLockedProjectGuard' `
    -WorkingDirectory $RepoRoot `
    -CheckCommand { & go test -count=1 -run TestSelfEnrollAndLockedProjectGuard ./internal/hub }

# 7. Web TypeScript/ESLint/Accessibility gate
Invoke-FileMutationDrill `
    -Id 'DRILL-WEB-ACCESSIBILITY' `
    -TargetRelativePath 'web/src/render.ts' `
    -FindText "main.setAttribute('aria-label', 'Project workspace')" `
    -ReplaceText "main.setAttribute('aria-label', '')" `
    -ExpectedPattern 'FAIL' `
    -WorkingDirectory (Join-Path $RepoRoot 'web') `
    -CheckCommand { & npm run test:unit }

# 7. Secret scanner canary (runs locally; skipped only if gitleaks absent on CI runner)
if (-not $CI -or (Get-Command gitleaks -ErrorAction SilentlyContinue)) {
    Invoke-GitleaksCanaryDrill
}

Write-Host ''
Write-Host '=== Red Drill Summary ==='
$Results | Format-Table -AutoSize
Write-Host "ALL $($Results.Count) RED DRILLS PASSED."
