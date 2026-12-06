# Upload country flag SVGs to the private R2 bucket.
# Source: flag-icons (MIT license) installed by `npm install`.
#
# Usage (from the project root):
#   powershell -ExecutionPolicy Bypass -File .\scripts\upload-flags.ps1
#   powershell -ExecutionPolicy Bypass -File .\scripts\upload-flags.ps1 -All

param(
  [string]$Bucket = "hjlab-flags",
  [string[]]$Countries = @("kr","us","jp","au","sg","hk","tw","cn","gb","de","fr","in","ca","vn","th"),
  [switch]$All
)

$src = Join-Path $PSScriptRoot "..\node_modules\flag-icons\flags\4x3"
if (-not (Test-Path $src)) {
  Write-Error "flag-icons not found. Run 'npm install' first."
  exit 1
}

if ($All) {
  $files = Get-ChildItem $src -Filter *.svg | Where-Object { $_.BaseName -match '^[a-z]{2}$' }
} else {
  $files = $Countries | ForEach-Object { Get-Item (Join-Path $src "$_.svg") }
}

foreach ($f in $files) {
  $key = "$($f.BaseName).svg"
  Write-Host "Uploading $key"
  npx wrangler r2 object put "$Bucket/$key" --file "$($f.FullName)" --content-type "image/svg+xml" --remote
}
