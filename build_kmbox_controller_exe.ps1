param(
    [switch]$InstallPyInstaller
)

$ErrorActionPreference = "Stop"

if ($InstallPyInstaller) {
    python -m pip install pyinstaller
}

python -m PyInstaller --onefile --windowed --name kmbox_controller .\kmbox_controller_gui.py

Write-Host ""
Write-Host "Build finished:"
Write-Host "  dist\kmbox_controller.exe"
