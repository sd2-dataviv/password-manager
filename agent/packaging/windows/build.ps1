<#
.SYNOPSIS
  Build pm-agent-<version>-x64.msi: the agent, a private copy of Python and the service wrapper.

.DESCRIPTION
  Needs Python 3.12 with pip (to fetch the cryptography wheels) and the WiX v5 tool:
      dotnet tool install --global wix --version 5.0.2
      wix extension add --global WixToolset.Util.wixext/5.0.2
  Everything downloaded is pinned by SHA-256. Run from anywhere:
      powershell -ExecutionPolicy Bypass -File agent\packaging\windows\build.ps1 [-OutDir <dir>]
  Prints the path of the MSI it wrote. The MSI isn't signed yet (decision W-Q1).
#>
param(
    [string]$OutDir = (Join-Path $PSScriptRoot '..\..\dist'),
    [string]$Python = 'python'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ProgressPreference = 'SilentlyContinue'  # Invoke-WebRequest is very slow with the progress bar

# Python's last 3.12 release with Windows binaries, and WinSW 2.12.0 for .NET Framework 4.6.1
# (part of every supported Windows 10 and 11).
$Downloads = @{
    python = @{
        Url    = 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip'
        Sha256 = '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3'
    }
    winsw  = @{
        Url    = 'https://github.com/winsw/winsw/releases/download/v2.12.0/WinSW.NET461.exe'
        Sha256 = 'b5066b7bbdfba1293e5d15cda3caaea88fbeab35bd5b38c41c913d492aadfc4f'
    }
}

$agent = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$here = $PSScriptRoot
$version = (Select-String -Path (Join-Path $agent 'pm_agent\__init__.py') -Pattern '^__version__ = "(.+)"$').Matches[0].Groups[1].Value
if (-not $version) { throw 'Cannot read the version from pm_agent\__init__.py' }

$build = Join-Path $agent 'build\windows'
$cache = Join-Path $agent 'build\cache'
$payload = Join-Path $build 'payload'
$service = Join-Path $build 'service'
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
New-Item -ItemType Directory -Force $payload, $service, $cache | Out-Null

function Get-Pinned([string]$name) {
    $d = $Downloads[$name]
    $file = Join-Path $cache ([IO.Path]::GetFileName($d.Url))
    if (-not (Test-Path $file)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri $d.Url -OutFile "$file.part"
        Move-Item -Force "$file.part" $file
    }
    $actual = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant()
    if ($actual -ne $d.Sha256) {
        Remove-Item -Force $file
        throw "$($d.Url): SHA-256 is $actual, expected $($d.Sha256)"
    }
    return $file
}

# 1. Python (embeddable): only the bundled folders are importable, and site is off.
$pythonDir = Join-Path $payload 'python'
Expand-Archive -Path (Get-Pinned 'python') -DestinationPath $pythonDir
Set-Content -Encoding ascii -Path (Join-Path $pythonDir 'python312._pth') -Value @(
    'python312.zip', '.', '..\lib', '..\app'
)

# 2. cryptography and its dependencies, as Windows wheels, checked against requirements.txt hashes.
& $Python -m pip install --quiet --disable-pip-version-check --no-deps --require-hashes `
    --only-binary=:all: --platform win_amd64 --python-version 3.12 --implementation cp `
    --target (Join-Path $payload 'lib') -r (Join-Path $here 'requirements.txt')
if ($LASTEXITCODE) { throw 'pip install failed' }
Get-ChildItem -Recurse -Directory -Filter '__pycache__' (Join-Path $payload 'lib') | Remove-Item -Recurse -Force
Get-ChildItem -Directory -Filter 'bin' (Join-Path $payload 'lib') | Remove-Item -Recurse -Force

# 3. The agent itself and its launcher.
$app = Join-Path $payload 'app\pm_agent'
New-Item -ItemType Directory -Force (Join-Path $app 'windows') | Out-Null
Copy-Item (Join-Path $agent 'pm_agent\*.py') $app
Copy-Item (Join-Path $agent 'pm_agent\windows\*.py') (Join-Path $app 'windows')
Copy-Item (Join-Path $here 'pm-agent.cmd') $payload

# 4. The service wrapper (its XML must sit next to it under the same name) and the default settings.
Copy-Item (Get-Pinned 'winsw') (Join-Path $service 'pm-agent-service.exe')
Copy-Item (Join-Path $here 'pm-agent-service.xml') $service
Copy-Item (Join-Path $agent 'packaging\windows\agent.conf') $service

# Check the bundle runs before packaging it.
$check = & (Join-Path $pythonDir 'python.exe') -I -B -c 'import pm_agent.cli, pm_agent.windows.inventory, cryptography.hazmat.primitives.asymmetric.ec; print(pm_agent.__version__)'
if ($LASTEXITCODE -or $check -ne $version) { throw "The bundled agent doesn't start ($check)" }

New-Item -ItemType Directory -Force $OutDir | Out-Null
$msi = Join-Path (Resolve-Path $OutDir).Path "pm-agent-$version-x64.msi"
wix build (Join-Path $here 'Product.wxs') -arch x64 -ext WixToolset.Util.wixext -d "Version=$version" `
    -bindpath "payload=$payload" -bindpath "service=$service" -o $msi
if ($LASTEXITCODE) { throw 'wix build failed' }
Remove-Item -Force ([IO.Path]::ChangeExtension($msi, '.wixpdb')) -ErrorAction SilentlyContinue
Write-Output $msi
