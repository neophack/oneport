# build-linux.ps1
$env:GOOS = "linux"
$env:GOARCH = "amd64"
go build -o dist/oneport-linux main.go
Write-Host "Linux dist build complete: dist/oneport-linux"