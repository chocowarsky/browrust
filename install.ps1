param(
    [string]$Version = "latest",
    [string]$InstallDir = "$env:LOCALAPPDATA\browrust\bin",
    [string]$Client = "auto",
    [string]$Profile = "default",
    [switch]$Persist,
    [switch]$NoSetup
)

$ErrorActionPreference = "Stop"
$Repo = "chocowarsky/browrust"
$AssetName = "browrust-x86_64-pc-windows-msvc.zip"

Write-Host "==> Installing browrust ($Version) for Windows..." -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("browrust-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

$Installed = $false
try {
    $ApiUrl = if ($Version -eq "latest") {
        "https://api.github.com/repos/$Repo/releases/latest"
    } else {
        "https://api.github.com/repos/$Repo/releases/tags/$Version"
    }

    Write-Host "    Checking GitHub Releases ($ApiUrl)..."
    $Release = Invoke-RestMethod -Uri $ApiUrl -Headers @{ "User-Agent" = "browrust-installer" }
    $ZipAsset = $Release.assets | Where-Object { $_.name -eq $AssetName } | Select-Object -First 1
    $SumAsset = $Release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1

    if ($ZipAsset) {
        $ZipPath = Join-Path $TmpDir $AssetName
        Write-Host "    Downloading $($ZipAsset.name) ($($Release.tag_name))..."
        Invoke-WebRequest -Uri $ZipAsset.browser_download_url -OutFile $ZipPath -UseBasicParsing

        if ($SumAsset) {
            $SumPath = Join-Path $TmpDir "SHA256SUMS.txt"
            Invoke-WebRequest -Uri $SumAsset.browser_download_url -OutFile $SumPath -UseBasicParsing
            $ExpectedLine = Get-Content $SumPath | Where-Object { $_ -match [regex]::Escape($AssetName) } | Select-Object -First 1
            if ($ExpectedLine) {
                $ExpectedHash = ($ExpectedLine -split '\s+')[0].Trim().ToUpperInvariant()
                $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($ExpectedHash -ne $ActualHash) {
                    throw "SHA-256 mismatch! Expected $ExpectedHash, got $ActualHash"
                }
                Write-Host "    SHA-256 verified OK." -ForegroundColor Green
            }
        }

        $ExtractDir = Join-Path $TmpDir "extract"
        Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
        $ExeSrc = Get-ChildItem -Path $ExtractDir -Filter "browrust.exe" -Recurse | Select-Object -First 1
        if (-not $ExeSrc) {
            throw "browrust.exe not found in archive"
        }
        Copy-Item -Path $ExeSrc.FullName -Destination (Join-Path $InstallDir "browrust.exe") -Force
        $Installed = $true
    }
} catch {
    Write-Warning "Prebuilt release download failed: $($_.Exception.Message)"
}

if (-not $Installed) {
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        Write-Host "    Falling back to 'cargo install --git https://github.com/$Repo --bin browrust'..." -ForegroundColor Yellow
        cargo install --git "https://github.com/$Repo" --bin browrust --locked
        $CargoBin = Join-Path $env:USERPROFILE ".cargo\bin\browrust.exe"
        if (Test-Path $CargoBin) {
            Copy-Item -Path $CargoBin -Destination (Join-Path $InstallDir "browrust.exe") -Force
            $Installed = $true
        }
    } else {
        Remove-Item -Recurse -Force -Path $TmpDir -ErrorAction SilentlyContinue
        throw "Could not download prebuilt binary and 'cargo' is not installed."
    }
}

Remove-Item -Recurse -Force -Path $TmpDir -ErrorAction SilentlyContinue

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath) { $UserPath = "" }
if (($UserPath -split ';') -notcontains $InstallDir) {
    $NewPath = if ($UserPath.TrimEnd(';')) { "$($UserPath.TrimEnd(';'));$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    Write-Host "    Added $InstallDir to user PATH." -ForegroundColor Green
}
if (($env:Path -split ';') -notcontains $InstallDir) {
    $env:Path = "$InstallDir;$env:Path"
}

$ExePath = Join-Path $InstallDir "browrust.exe"
Write-Host "==> Installed: $ExePath" -ForegroundColor Green

if (-not $NoSetup) {
    $SetupArgs = @("setup", "--client", $Client, "--profile", $Profile)
    if ($Persist) { $SetupArgs += "--persist" }
    Write-Host "==> Configuring AI client MCP + SKILL.md..." -ForegroundColor Cyan
    & $ExePath @SetupArgs
    Write-Host "==> Running browrust doctor..." -ForegroundColor Cyan
    & $ExePath doctor --profile $Profile
}
