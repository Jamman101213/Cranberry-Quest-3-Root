[CmdletBinding()]
param(
    [switch]$SkipVerify
)

$ErrorActionPreference = 'Stop'
$ReleaseDir = $PSScriptRoot
$Quest3SDir = Join-Path $ReleaseDir 'quest3s'
$ExpectedHashes = @{
    'Quest 3'  = 'ed7e56f8928691ae8f89f9a7a037bc4071b51725e641394f66070bb1c59ceeec'
    'Quest 3S' = 'c683693822cb29bf92e47e58ceee91f08a2b578dce29b9479cbcfe80b506fb7b'
}

function Find-Exe([string]$Name) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

Push-Location $ReleaseDir
try {
    $cargo = Find-Exe 'cargo.exe'
    $rustc = Find-Exe 'rustc.exe'
    if (-not $cargo -or -not $rustc) {
        throw 'cargo.exe and rustc.exe must be on PATH (install the stable Rust toolchain).'
    }

    $rcInfo = & $rustc -vV
    if ($LASTEXITCODE -ne 0) { throw 'rustc -vV failed.' }
    $hostLine = @($rcInfo | Where-Object { $_ -match '^host:\s*(\S+)' }) | Select-Object -First 1
    if (-not $hostLine -or $hostLine -notmatch '^host:\s*(\S+)') { throw 'Could not determine the rustc host triple.' }
    $hostTriple = $Matches[1]
    $sysrootRaw = & $rustc --print sysroot
    if ($LASTEXITCODE -ne 0 -or -not $sysrootRaw) { throw 'rustc --print sysroot failed.' }
    $sysroot = (@($sysrootRaw)[0]).Trim()

    $toolBin = Join-Path $sysroot "lib\rustlib\$hostTriple\bin"
    $lld = Join-Path $toolBin 'rust-lld.exe'
    $objcopy = Join-Path $toolBin 'rust-objcopy.exe'
    if (-not (Test-Path -LiteralPath $lld)) { throw "rust-lld.exe not found at $lld" }
    if (-not (Test-Path -LiteralPath $objcopy)) { throw "rust-objcopy.exe not found at $objcopy" }

    $env:PATH = "$toolBin;$env:PATH"
    $env:CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER = $lld
    Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
    Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
    Remove-Item Env:CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS -ErrorAction SilentlyContinue

    # The host test build links with the MSVC linker and needs the Windows SDK
    # import libraries in LIB when the shell was not started by a VS prompt.
    $libDirs = @()
    $programFilesX86 = [Environment]::GetFolderPath('ProgramFilesX86')
    if (-not $programFilesX86) { $programFilesX86 = [Environment]::GetFolderPath('ProgramFiles') }
    $kitsLib = Join-Path $programFilesX86 'Windows Kits\10\Lib'
    if (Test-Path -LiteralPath $kitsLib) {
        $latest = Get-ChildItem -LiteralPath $kitsLib -Directory |
            Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'um\x64') } |
            Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } } -Descending |
            Select-Object -First 1
        if ($latest) {
            $libDirs += (Join-Path $latest.FullName 'um\x64')
            $libDirs += (Join-Path $latest.FullName 'ucrt\x64')
        }
    }
    $debugLib = Join-Path $programFilesX86 'Windows Kits\10\Debuggers\lib\x64'
    if (Test-Path -LiteralPath $debugLib) { $libDirs += $debugLib }
    if ($env:LIB) { $libDirs += $env:LIB }
    if ($libDirs.Count -gt 0) { $env:LIB = ($libDirs -join ';') }

    # Path remapping keeps the local user profile and cargo registry layout out
    # of panic-location strings in the final static executable. Use the
    # encoded form so paths containing spaces stay a single flag.
    $sep = [char]0x1f
    $profileDir = $env:USERPROFILE.TrimEnd('\')
    $registrySrc = Join-Path $profileDir '.cargo\registry\src\index.crates.io-1949cf8c6b5b557f'
    $cargoHome = Join-Path $profileDir '.cargo'
    $rustFlags = @(
        '-C', 'linker-flavor=ld.lld',
        '-C', 'link-arg=--gc-sections',
        '-C', 'link-arg=--icf=all',
        # least-specific first: with several matching prefixes rustc applies
        # the last matching entry, so the registry rule must come last.
        "--remap-path-prefix=$profileDir=~",
        "--remap-path-prefix=$cargoHome=~",
        "--remap-path-prefix=$registrySrc=libs"
    )

    function Build-ReleaseTarget {
        param(
            [Parameter(Mandatory)][string]$Name,
            [Parameter(Mandatory)][string]$CrateDir
        )
        $manifest = Join-Path $CrateDir 'Cargo.toml'
        if (-not (Test-Path -LiteralPath $manifest)) {
            throw "$Name manifest not found: $manifest"
        }

        # The host test build must not inherit the cross-only flags.
        Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue

        Write-Host "== $Name host unit tests =="
        & $cargo test --manifest-path $manifest --locked
        if ($LASTEXITCODE -ne 0) { throw "$Name cargo test failed (exit $LASTEXITCODE)" }

        $env:CARGO_ENCODED_RUSTFLAGS = ($rustFlags -join $sep)

        Write-Host "== $Name aarch64-unknown-linux-musl release build =="
        & $cargo build --manifest-path $manifest --locked --release --target aarch64-unknown-linux-musl
        if ($LASTEXITCODE -ne 0) { throw "$Name cargo build failed (exit $LASTEXITCODE)" }

        $built = Join-Path $CrateDir 'target\aarch64-unknown-linux-musl\release\wq7x_run'
        if (-not (Test-Path -LiteralPath $built)) { throw "$Name expected build artifact missing: $built" }
        $outDir = Join-Path $CrateDir 'out'
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        $final = Join-Path $outDir 'wq7x_run'
        Copy-Item -LiteralPath $built -Destination $final -Force

        # .comment only names the producing compiler/linker versions; drop it.
        & $objcopy --remove-section=.comment $final
        if ($LASTEXITCODE -ne 0) { throw "$Name rust-objcopy failed (exit $LASTEXITCODE)" }

        $hash = (Get-FileHash -LiteralPath $final -Algorithm SHA256).Hash.ToLowerInvariant()
        $size = (Get-Item -LiteralPath $final).Length
        Write-Host "Built $final ($size bytes) sha256=$hash"

        $expected = $ExpectedHashes[$Name]
        if (-not $expected) {
            throw "$Name has no pinned expected binary hash."
        }
        if ($hash -ne $expected) {
            throw "$Name binary hash mismatch: got $hash, expected $expected"
        }
    }

    Build-ReleaseTarget -Name 'Quest 3' -CrateDir $ReleaseDir
    Build-ReleaseTarget -Name 'Quest 3S' -CrateDir $Quest3SDir

    if (-not $SkipVerify) {
        $python = Find-Exe 'python.exe'
        if (-not $python) { $python = Find-Exe 'python' }
        $verify = Join-Path $ReleaseDir 'verify.py'
        if (-not $python) { throw 'python (with pyelftools and capstone) is required for verify.py; pass -SkipVerify to skip.' }
        if (-not (Test-Path -LiteralPath $verify)) { throw "verify.py not found at $verify" }
        & $python $verify
        if ($LASTEXITCODE -ne 0) { throw "verify.py failed (exit $LASTEXITCODE)" }
    }
} finally {
    Pop-Location
}
