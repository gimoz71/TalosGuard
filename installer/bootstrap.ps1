<#
.SYNOPSIS
    TalosGuard Universal Portable Bootstrapper (Windows 10/11 x64).
.DESCRIPTION
    1. Verifies 64-bit Windows environment.
    2. Detects an installed Python 3.10-3.13 (64-bit) via py launcher, PATH, or Registry.
    3. Falls back to downloading and configuring Python Embeddable inside runtime\python\.
    4. Creates isolated .venv and installs requirements.txt.
    5. Runs backend\hardware_profiler.py --preflight as pre-flight gatekeeper.
#>

[CmdletBinding()]
param(
    [switch]$SkipPreflight,
    [switch]$ForceEmbeddable
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Ensure TLS 1.2 for downloads on Windows PowerShell 5.1
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # Ignore if already configured by OS defaults
}

# Dynamic paths (zero hardcoded locations)
$ProjectRoot    = Split-Path -Parent $PSScriptRoot
$RuntimeDir     = Join-Path $ProjectRoot "runtime"
$EmbedPythonDir = Join-Path $RuntimeDir  "python"
$VenvDir        = Join-Path $ProjectRoot ".venv"
$VenvPython     = Join-Path $VenvDir     "Scripts\python.exe"
$ReqFile        = Join-Path $ProjectRoot "requirements.txt"
$ProfilerScript = Join-Path $ProjectRoot "backend\hardware_profiler.py"

# Fallback Python Embeddable version (Python 3.12.x x64)
$EmbedVersion   = "3.12.8"
$EmbedZipUrl    = "https://www.python.org/ftp/python/$EmbedVersion/python-$EmbedVersion-embed-amd64.zip"
$GetPipUrl      = "https://bootstrap.pypa.io/get-pip.py"

function Write-Step {
    param([string]$Message)
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    Write-Host "    [OK] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "    [AVVISO] $Message" -ForegroundColor Yellow
}

function Write-Err {
    param([string]$Message)
    Write-Host "    [ERRORE] $Message" -ForegroundColor Red
}

function Invoke-NativeQuiet {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $FilePath @Arguments 2>&1
        $code = $LASTEXITCODE
        return [PSCustomObject]@{
            ExitCode = $code
            Output   = $output
        }
    } catch {
        return [PSCustomObject]@{
            ExitCode = 1
            Output   = @($_.Exception.Message)
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

function Test-ValidPython {
    param([string]$ExePath)

    if ([string]::IsNullOrWhiteSpace($ExePath)) { return $null }
    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { return $null }
    # Skip Microsoft Store execution alias stubs
    if ($ExePath -match "\\WindowsApps\\python") { return $null }

    try {
        $code = "import sys; v=sys.version_info; print(f'{v.major}.{v.minor}.{v.micro}|{64 if sys.maxsize > 2**32 else 32}')"
        $res = Invoke-NativeQuiet -FilePath $ExePath -Arguments @("-c", $code)
        if ($res.ExitCode -ne 0 -or $null -eq $res.Output) {
            return $null
        }
        $line = ($res.Output | Where-Object { $_ -is [string] } | Select-Object -First 1)
        if ([string]::IsNullOrWhiteSpace($line)) {
            $line = ($res.Output | Select-Object -First 1).ToString()
        }
        $line = $line.Trim()
        $parts = $line -split "\|"
        if ($parts.Count -ne 2) { return $null }

        $ver = [version]$parts[0]
        $bits = [int]$parts[1]

        if ($bits -eq 64 -and $ver.Major -eq 3 -and $ver.Minor -ge 10 -and $ver.Minor -le 13) {
            return [PSCustomObject]@{
                Path    = $ExePath
                Version = $ver
                Bits    = $bits
            }
        }
    } catch {
        return $null
    }
    return $null
}

function Find-SystemPython {
    $candidates = New-Object System.Collections.Generic.List[string]

    # 1. Windows Python Launcher (py -0p)
    $pyCmd = Get-Command "py.exe" -ErrorAction SilentlyContinue
    if ($null -ne $pyCmd) {
        try {
            $pyRes = Invoke-NativeQuiet -FilePath $pyCmd.Source -Arguments @("-0p")
            foreach ($entry in $pyRes.Output) {
                $entryStr = "$entry"
                if ($entryStr -match "^\s*-V:3\.(13|12|11|10)\S*\s+(?:\*\s+)?(.+?\.exe)\s*$") {
                    $pathCandidate = $Matches[2].Trim()
                    if (-not $candidates.Contains($pathCandidate)) {
                        $candidates.Add($pathCandidate)
                    }
                } elseif ($entryStr -match "^\s*-3\.(13|12|11|10)-64\s+(?:\*\s+)?(.+?\.exe)\s*$") {
                    $pathCandidate = $Matches[2].Trim()
                    if (-not $candidates.Contains($pathCandidate)) {
                        $candidates.Add($pathCandidate)
                    }
                }
            }
        } catch {
            # Ignore py launcher failures
        }
    }

    # 2. PATH lookup
    foreach ($name in @("python.exe", "python3.exe")) {
        $found = Get-Command $name -All -ErrorAction SilentlyContinue
        foreach ($cmd in $found) {
            if ($cmd.Source -and -not $candidates.Contains($cmd.Source)) {
                $candidates.Add($cmd.Source)
            }
        }
    }

    # 3. Windows Registry (HKCU & HKLM)
    $regRoots = @(
        "HKCU:\SOFTWARE\Python\PythonCore",
        "HKLM:\SOFTWARE\Python\PythonCore"
    )
    foreach ($root in $regRoots) {
        foreach ($minor in @("3.13", "3.12", "3.11", "3.10")) {
            $keyPath = Join-Path $root "$minor\InstallPath"
            if (Test-Path $keyPath) {
                try {
                    $props = Get-ItemProperty -Path $keyPath -ErrorAction SilentlyContinue
                    $exe = $null
                    if ($props.PSObject.Properties.Name -contains "ExecutablePath" -and $props.ExecutablePath) {
                        $exe = $props.ExecutablePath
                    } elseif ($props.'(default)') {
                        $exe = Join-Path $props.'(default)' "python.exe"
                    }
                    if ($exe -and -not $candidates.Contains($exe)) {
                        $candidates.Add($exe)
                    }
                } catch {
                    # Ignore registry read errors
                }
            }
        }
    }

    # Evaluate candidates and pick the newest valid 3.10-3.13 x64
    $valid = @()
    foreach ($c in $candidates) {
        $info = Test-ValidPython -ExePath $c
        if ($null -ne $info) {
            $valid += $info
        }
    }

    if ($valid.Count -gt 0) {
        return ($valid | Sort-Object -Property Version -Descending | Select-Object -First 1)
    }
    return $null
}

function Install-EmbeddablePython {
    Write-Step "Installazione Python Embeddable $EmbedVersion (x64) in runtime\python\"
    New-Item -ItemType Directory -Path $EmbedPythonDir -Force | Out-Null

    $embedExe = Join-Path $EmbedPythonDir "python.exe"
    $existing = Test-ValidPython -ExePath $embedExe
    if ($null -eq $existing) {
        $zipPath = Join-Path $RuntimeDir "python-$EmbedVersion-embed-amd64.zip"
        Write-Host "    Download da $EmbedZipUrl ..."
        Invoke-WebRequest -Uri $EmbedZipUrl -OutFile $zipPath -UseBasicParsing
        Expand-Archive -Path $zipPath -DestinationPath $EmbedPythonDir -Force
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        Write-Ok "Python Embeddable estratto in $EmbedPythonDir"
    } else {
        Write-Ok "Python Embeddable gia presente: $($existing.Version)"
    }

    # Enable site-packages in python3XX._pth
    $pthFile = Get-ChildItem -Path $EmbedPythonDir -Filter "python*._pth" | Select-Object -First 1
    if ($null -ne $pthFile) {
        $lines = Get-Content -LiteralPath $pthFile.FullName
        $updated = @()
        $hasSite = $false
        $hasSitePackages = $false
        foreach ($line in $lines) {
            if ($line -match "^\s*#\s*import\s+site\s*$") {
                $updated += "import site"
                $hasSite = $true
            } elseif ($line -match "^\s*import\s+site\s*$") {
                $updated += $line
                $hasSite = $true
            } else {
                if ($line.Trim() -eq "Lib\site-packages") { $hasSitePackages = $true }
                $updated += $line
            }
        }
        if (-not $hasSitePackages) {
            $updated = @("Lib\site-packages") + $updated
        }
        if (-not $hasSite) {
            $updated += "import site"
        }
        Set-Content -LiteralPath $pthFile.FullName -Value $updated -Encoding ASCII
        Write-Ok "Configurato $($pthFile.Name) (import site abilitato)"
    }

    # Bootstrap pip if missing
    $pipCheck = Invoke-NativeQuiet -FilePath $embedExe -Arguments @("-m", "pip", "--version")
    if ($pipCheck.ExitCode -ne 0) {
        $getPipPath = Join-Path $RuntimeDir "get-pip.py"
        Write-Host "    Download e configurazione pip per Python Embeddable..."
        Invoke-WebRequest -Uri $GetPipUrl -OutFile $getPipPath -UseBasicParsing
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $embedExe $getPipPath --no-warn-script-location
            $getPipCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($getPipCode -ne 0) {
            throw "Impossibile installare pip in Python Embeddable."
        }
        Remove-Item -LiteralPath $getPipPath -Force -ErrorAction SilentlyContinue
        Write-Ok "pip installato nel runtime portabile"
    }

    # Embeddable Python omits stdlib venv: install virtualenv to create isolated .venv
    $veCheck = Invoke-NativeQuiet -FilePath $embedExe -Arguments @("-m", "virtualenv", "--version")
    if ($veCheck.ExitCode -ne 0) {
        Write-Host "    Installazione virtualenv nel runtime portabile..."
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $embedExe -m pip install --quiet --no-warn-script-location virtualenv
            $veCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($veCode -ne 0) {
            throw "Impossibile installare virtualenv in Python Embeddable."
        }
    }

    return (Test-ValidPython -ExePath $embedExe)
}

# ==============================================================================
# MAIN BOOTSTRAP FLOW
# ==============================================================================

Write-Step "1/5 - Verifica architettura di sistema"
if (-not [Environment]::Is64BitOperatingSystem) {
    Write-Err "TalosGuard richiede Windows 10/11 a 64-bit (x64)."
    exit 2
}
$osCaption = (Get-CimInstance Win32_OperatingSystem).Caption
$osBuild   = [Environment]::OSVersion.Version.Build
Write-Ok "$osCaption (Build $osBuild, x64)"

Write-Step "2/5 - Rilevamento interprete Python (3.10 - 3.13 x64)"
$pythonInfo = $null
$isEmbeddable = $false

if (-not $ForceEmbeddable) {
    $pythonInfo = Find-SystemPython
}

if ($null -ne $pythonInfo) {
    Write-Ok "Python di sistema trovato: $($pythonInfo.Version) ($($pythonInfo.Path))"
} else {
    Write-Warn "Nessun Python 3.10-3.13 x64 trovato nel sistema. Attivo fallback portabile..."
    $pythonInfo = Install-EmbeddablePython
    $isEmbeddable = $true
    if ($null -eq $pythonInfo) {
        Write-Err "Impossibile configurare Python Embeddable."
        exit 1
    }
}

Write-Step "3/5 - Preparazione ambiente virtuale isolato (.venv)"
$venvValid = Test-ValidPython -ExePath $VenvPython
if ($null -ne $venvValid) {
    Write-Ok "Ambiente .venv gia presente e valido (Python $($venvValid.Version))"
} else {
    if (Test-Path -LiteralPath $VenvDir) {
        Write-Warn "Rimuovo .venv non valido o incompleto..."
        Remove-Item -LiteralPath $VenvDir -Recurse -Force
    }
    if ($isEmbeddable) {
        & $pythonInfo.Path -m virtualenv "$VenvDir"
    } else {
        & $pythonInfo.Path -m venv "$VenvDir"
    }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $VenvPython)) {
        Write-Err "Creazione ambiente virtuale .venv fallita."
        exit 1
    }
    Write-Ok "Ambiente virtuale creato in $VenvDir"
}

Write-Step "4/5 - Installazione dipendenze Python (requirements.txt)"
if (-not (Test-Path -LiteralPath $ReqFile)) {
    Write-Err "File requirements.txt non trovato in $ProjectRoot"
    exit 1
}

$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & $VenvPython -m pip install --upgrade pip --disable-pip-version-check --quiet
    & $VenvPython -m pip install -r "$ReqFile" --disable-pip-version-check
    $pipInstallCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevEap
}
if ($pipInstallCode -ne 0) {
    Write-Err "Installazione dipendenze fallita."
    exit 1
}
Write-Ok "Dipendenze installate correttamente in .venv"

Write-Step "5/5 - Hardware Profiler & Pre-Flight Gatekeeper"
if ($SkipPreflight) {
    Write-Warn "Pre-flight saltato su richiesta (-SkipPreflight)."
    exit 0
}

if (Test-Path -LiteralPath $ProfilerScript) {
    & $VenvPython "$ProfilerScript" --preflight
    $profilerCode = $LASTEXITCODE
    if ($profilerCode -ne 0) {
        Write-Err "Pre-Flight Gatekeeper terminato con codice $profilerCode."
        exit $profilerCode
    }
    Write-Ok "Controllo hardware superato e profilo salvato."
} else {
    Write-Warn "backend\hardware_profiler.py non ancora presente (verra implementato allo Step 2)."
}

exit 0
