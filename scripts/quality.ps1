[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet(
        'format',
        'format:check',
        'lint',
        'typecheck',
        'test',
        'test:unit',
        'test:integration',
        'test:e2e',
        'test:red',
        'build',
        'security:audit',
        'deadcode',
        'quality',
        'quality:ci'
    )]
    [string]$Task = 'quality'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$WebDir = Join-Path $RepoRoot 'web'

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Label,
        [Parameter(Mandatory = $true)]
        [scriptblock]$Action
    )

    Write-Host "==> $Label"
    & $Action
    if ($LASTEXITCODE -ne 0) {
        throw "Gate failed ($LASTEXITCODE): $Label"
    }
}

function Invoke-WebCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Label,
        [Parameter(Mandatory = $true)]
        [string[]]$NpmArgs
    )

    Push-Location $WebDir
    try {
        Write-Host "==> $Label"
        & npm @NpmArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Gate failed ($LASTEXITCODE): $Label"
        }
    }
    finally {
        Pop-Location
    }
}

function Invoke-GoFormatCheck {
    Write-Host '==> gofmt check'
    $unformatted = & gofmt -l cmd internal
    if ($LASTEXITCODE -ne 0) {
        throw "gofmt exited with code $LASTEXITCODE"
    }
    if ($unformatted) {
        throw "Unformatted Go files:`n$($unformatted -join "`n")"
    }
}

function Invoke-Format {
    Invoke-Native -Label 'gofmt -w' -Action { & gofmt -w cmd internal }
    Invoke-WebCommand -Label 'web format' -NpmArgs @('run', 'format')
}

function Invoke-FormatCheck {
    Invoke-GoFormatCheck
    Invoke-WebCommand -Label 'web format:check' -NpmArgs @('run', 'format:check')
}

function Invoke-Typecheck {
    Invoke-Native -Label 'go vet' -Action { & go vet ./cmd/... ./internal/... }
    Invoke-WebCommand -Label 'web typecheck' -NpmArgs @('run', 'typecheck')
}

function Invoke-Lint {
    Invoke-Native -Label 'go vet' -Action { & go vet ./cmd/... ./internal/... }
    Invoke-Native -Label 'staticcheck' -Action { & staticcheck ./cmd/... ./internal/... }
    Invoke-WebCommand -Label 'web lint (eslint, stylelint, html-validate)' -NpmArgs @('run', 'lint')
    Invoke-WebCommand -Label 'web dupcheck (jscpd)' -NpmArgs @('run', 'dupcheck')
    Invoke-Native -Label 'PSScriptAnalyzer' -Action {
        Invoke-ScriptAnalyzer -Path (Join-Path $RepoRoot 'scripts') -Recurse -Settings (Join-Path $RepoRoot 'PSScriptAnalyzerSettings.psd1') -EnableExit -ErrorAction Stop
    }
    Invoke-Native -Label 'actionlint' -Action { & actionlint }
    Invoke-Native -Label 'zizmor' -Action { & zizmor --no-progress --offline .github/workflows }
}

function Invoke-Deadcode {
    Invoke-Native -Label 'go deadcode' -Action {
        $output = & deadcode ./cmd/agentx
        if ($LASTEXITCODE -ne 0) {
            return
        }
        if ($output) {
            Write-Host ($output -join "`n")
            $global:LASTEXITCODE = 1
        }
    }
    Invoke-WebCommand -Label 'web deadcode (knip + dpdm)' -NpmArgs @('run', 'deadcode')
}

function Invoke-Build {
    Invoke-WebCommand -Label 'web build (Vite -> internal/ui/dist)' -NpmArgs @('run', 'build')
    $binDir = Join-Path $RepoRoot 'bin'
    if (-not (Test-Path $binDir)) {
        New-Item -ItemType Directory -Path $binDir | Out-Null
    }
    $ext = if ($IsWindows -or $env:OS -eq 'Windows_NT') { '.exe' } else { '' }
    $binPath = Join-Path $binDir "agentx$ext"
    $prevCgo = $env:CGO_ENABLED
    try {
        $env:CGO_ENABLED = '0'
        Invoke-Native -Label 'go build static binary' -Action {
            & go build -trimpath -o $binPath ./cmd/agentx
        }
    }
    finally {
        $env:CGO_ENABLED = $prevCgo
    }
}

function Invoke-TestUnit {
    Invoke-Native -Label 'go unit tests' -Action {
        & go test -count=1 ./internal/domain/... ./internal/config/... ./internal/security/... ./internal/clipboard/... ./internal/files/... ./internal/service/... ./internal/deploy/...
    }
    Invoke-WebCommand -Label 'web unit + accessibility tests' -NpmArgs @('run', 'test')
}

function Invoke-TestIntegration {
    Invoke-WebCommand -Label 'web build for embedded UI integration' -NpmArgs @('run', 'build')
    Invoke-Native -Label 'go integration tests' -Action {
        & go test -count=1 ./internal/store/... ./internal/hub/... ./internal/client/... ./internal/mcp/...
    }
}

function Invoke-TestE2E {
    Invoke-Build
    Invoke-Native -Label 'go CLI end-to-end tests' -Action {
        & go test -count=1 ./cmd/agentx/...
    }
}

function Invoke-TestAll {
    Invoke-Build
    Invoke-WebCommand -Label 'web tests + coverage' -NpmArgs @('run', 'test')
    Invoke-Native -Label 'go full test suite + coverage' -Action {
        & go test '-count=1' '-coverprofile=coverage.out' ./cmd/... ./internal/...
    }
}

function Invoke-SecurityAudit {
    Invoke-Native -Label 'govulncheck' -Action { & govulncheck ./cmd/... ./internal/... }
    Invoke-Native -Label 'osv-scanner' -Action { & osv-scanner scan source -r . }
    Invoke-Native -Label 'gitleaks git scan' -Action { & gitleaks git --redact }
    Invoke-Native -Label 'semgrep SAST' -Action {
        & semgrep scan --config p/golang --config p/typescript --config p/secrets --error --exclude web/node_modules --exclude internal/ui/dist --exclude bin --exclude dist cmd internal web/src
    }
    Invoke-WebCommand -Label 'npm audit' -NpmArgs @('run', 'security:audit')
}

function Invoke-RedDrill {
    Invoke-Native -Label 'red drills' -Action {
        & pwsh -NoProfile -File (Join-Path $PSScriptRoot 'red-drills.ps1')
    }
}

Push-Location $RepoRoot
try {
    switch ($Task) {
        'format' { Invoke-Format }
        'format:check' { Invoke-FormatCheck }
        'typecheck' { Invoke-Typecheck }
        'lint' { Invoke-Lint }
        'deadcode' { Invoke-Deadcode }
        'build' { Invoke-Build }
        'test:unit' { Invoke-TestUnit }
        'test:integration' { Invoke-TestIntegration }
        'test:e2e' { Invoke-TestE2E }
        'test' { Invoke-TestAll }
        'security:audit' { Invoke-SecurityAudit }
        'test:red' { Invoke-RedDrill }
        'quality' {
            Invoke-FormatCheck
            Invoke-Build
            Invoke-Typecheck
            Invoke-Lint
            Invoke-Deadcode
            Invoke-TestAll
            Invoke-SecurityAudit
            Invoke-RedDrill
        }
        'quality:ci' {
            Invoke-FormatCheck
            Invoke-Build
            Invoke-Typecheck
            Invoke-Lint
            Invoke-Deadcode
            Invoke-TestAll
            Invoke-SecurityAudit
            Invoke-RedDrill
        }
    }
    Write-Host "OK: task '$Task' passed."
}
finally {
    Pop-Location
}
