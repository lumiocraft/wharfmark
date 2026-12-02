# Builds both Windows architectures and a zip, the same way the release
# workflow does. Run from the repo root:  .\build.ps1
$ErrorActionPreference = "Stop"
$v = "1.0.0"
go test ./...
New-Item -ItemType Directory -Force dist | Out-Null
foreach ($arch in 'amd64','arm64') {
  $env:GOOS = 'windows'; $env:GOARCH = $arch
  go build -trimpath -ldflags "-s -w -X main.version=$v" -o "dist/wharfmark.exe" ./cmd/wharfmark
  $dir = "dist/wharfmark-$v-windows-$arch"
  New-Item -ItemType Directory -Force $dir | Out-Null
  Move-Item -Force dist/wharfmark.exe "$dir/wharfmark.exe"
  Copy-Item README.md, LICENSE $dir
  Compress-Archive -Force -Path "$dir/*" -DestinationPath "dist/wharfmark-$v-windows-$arch.zip"
}
Write-Host "Built dist/wharfmark-$v-windows-amd64.zip and arm64.zip"
