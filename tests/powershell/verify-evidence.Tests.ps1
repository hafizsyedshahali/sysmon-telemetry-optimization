# Pester 5 tests for verify-evidence.ps1 and parse checks for every script.
# Run:  Invoke-Pester -Path tests/powershell -Output Detailed
# These tests are cross-platform (Windows PowerShell 5.1 / PowerShell 7) and touch only temp files.

BeforeAll {
    $script:Root = (Resolve-Path ([IO.Path]::Combine($PSScriptRoot, '..', '..'))).ProviderPath  # 5.1-safe
    $script:Verify = Join-Path $Root 'scripts/powershell/verify-evidence.ps1'
    $script:Pwsh = (Get-Process -Id $PID).Path

    function Invoke-Verify([string[]]$ArgList) {
        $out = & $script:Pwsh -NoProfile -File $script:Verify @ArgList 2>&1
        [pscustomobject]@{ Code = $LASTEXITCODE; Output = ($out -join "`n") }
    }
}

Describe 'All PowerShell scripts parse without errors' {
    It '<_> parses' -ForEach (Get-ChildItem ([IO.Path]::Combine($PSScriptRoot, '..', '..', 'scripts', 'powershell')) -Filter *.ps1 | ForEach-Object Name) {
        $tokens = $null; $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $script:Root "scripts/powershell/$_"), [ref]$tokens, [ref]$errors) | Out-Null
        $errors | Should -BeNullOrEmpty
    }
}

Describe 'verify-evidence.ps1' {
    BeforeEach {
        $script:Dir = Join-Path ([IO.Path]::GetTempPath()) ("ve-" + [guid]::NewGuid())
        New-Item -ItemType Directory -Path (Join-Path $Dir 'sub') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $Dir 'a.txt') -Value 'alpha' -NoNewline
        Set-Content -LiteralPath (Join-Path $Dir 'sub/b.csv') -Value 'x,y' -NoNewline
    }
    AfterEach { Remove-Item -LiteralPath $Dir -Recurse -Force }

    It 'creates an LF manifest that then verifies' {
        (Invoke-Verify @('-BaseDirectory', $Dir, '-Mode', 'Create')).Code | Should -Be 0
        $raw = [IO.File]::ReadAllText((Join-Path $Dir 'SHA256SUMS.txt'))
        $raw | Should -Not -Match "`r"
        $raw | Should -Match '\./sub/b\.csv'
        $r = Invoke-Verify @('-BaseDirectory', $Dir)
        $r.Code | Should -Be 0
        $r.Output | Should -Match '2 checked, 2 OK, 0 problems'
    }

    It 'sets $LASTEXITCODE to 0 on success when called in the same session' {
        Invoke-Verify @('-BaseDirectory', $Dir, '-Mode', 'Create') | Out-Null
        $global:LASTEXITCODE = $null
        & $script:Verify -BaseDirectory $Dir | Out-Null
        $LASTEXITCODE | Should -Be 0
    }

    It 'detects a tampered file' {
        Invoke-Verify @('-BaseDirectory', $Dir, '-Mode', 'Create') | Out-Null
        Add-Content -LiteralPath (Join-Path $Dir 'a.txt') -Value 'tampered'
        $r = Invoke-Verify @('-BaseDirectory', $Dir)
        $r.Code | Should -Be 1
        $r.Output | Should -Match 'FAILED'
    }

    It 'reports a missing file' {
        Invoke-Verify @('-BaseDirectory', $Dir, '-Mode', 'Create') | Out-Null
        Remove-Item -LiteralPath (Join-Path $Dir 'a.txt')
        (Invoke-Verify @('-BaseDirectory', $Dir)).Output | Should -Match 'MISSING'
    }

    It 'rejects path traversal entries' {
        $h = '0' * 64
        Set-Content -LiteralPath (Join-Path $Dir 'SHA256SUMS.txt') -Value "$h  ../../etc/hosts"
        $r = Invoke-Verify @('-BaseDirectory', $Dir)
        $r.Code | Should -Be 1
        $r.Output | Should -Match 'REJECTED'
    }
}

Describe 'Safety guards (static checks)' {
    It 'stress-test.ps1 enforces a 20,000-file cap and acknowledgement' {
        $src = Get-Content -Raw (Join-Path $script:Root 'scripts/powershell/stress-test.ps1')
        $src | Should -Match 'ValidateRange\(1, 20000\)'
        $src | Should -Match 'AcknowledgeHighVolume'
        $src | Should -Match "ConfirmImpact = 'High'"
    }
    It 'cleanup-test-artifacts.ps1 is preview-by-default and marker-gated' {
        $src = Get-Content -Raw (Join-Path $script:Root 'scripts/powershell/cleanup-test-artifacts.ps1')
        $src | Should -Match '\[switch\]\$Execute'
        $src | Should -Match '\.soc-stress-test'
        $src | Should -Match 'ReparsePoint'
    }
}
