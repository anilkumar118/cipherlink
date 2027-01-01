# Builds dist\0xCipherLink.msix for the Microsoft Store, once store\identity.json is filled in.
# Microsoft signs the package itself after you submit it, so it needs no certificate here.
# Run it from the "app" folder, after the .exe has been built.
$ErrorActionPreference = "Stop"
$id = Get-Content "$PSScriptRoot\identity.json" -Raw | ConvertFrom-Json
$fields = "name", "publisher", "publisher_display_name", "display_name"
$empty = @($fields | Where-Object { -not $id.$_ })
if ($empty.Count -eq $fields.Count) {
    Write-Host "store\identity.json is not filled in yet, so no Store package was made."
    exit 0
}
if ($empty.Count) { throw "store\identity.json: also fill in $($empty -join ', ')" }

$version = if ($env:VERSION) { "$env:VERSION.0" } else { "1.0.0.0" }
$folder = Join-Path ([IO.Path]::GetTempPath()) "cipherlink-msix"
if (Test-Path $folder) { Remove-Item $folder -Recurse -Force }
New-Item -ItemType Directory -Force (Join-Path $folder "images") | Out-Null
Copy-Item "dist\0xCipherLink.exe" $folder
Copy-Item "$PSScriptRoot\images\*.png" (Join-Path $folder "images")

$manifest = Get-Content "$PSScriptRoot\AppxManifest.xml" -Raw
foreach ($field in $fields) {
    $safe = [System.Security.SecurityElement]::Escape($id.$field)
    $manifest = $manifest.Replace("__$($field.ToUpper())__", $safe)
}
$manifest = $manifest.Replace("__VERSION__", $version)
$manifest | Set-Content (Join-Path $folder "AppxManifest.xml") -Encoding utf8

$makeappx = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" |
    Sort-Object FullName | Select-Object -Last 1
if (-not $makeappx) { throw "makeappx.exe (part of the Windows SDK) was not found" }
& $makeappx.FullName pack /d $folder /p "dist\0xCipherLink.msix" /o
if ($LASTEXITCODE) { throw "The Store package could not be made" }
