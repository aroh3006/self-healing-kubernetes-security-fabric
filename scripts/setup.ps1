# One time setup. Creates the Python venv inside the repository (on D:) and installs dependencies.
$root = Split-Path -Parent $PSScriptRoot
python -m venv "$root\.venv"
& "$root\.venv\Scripts\python.exe" -m pip install -r "$root\backend\requirements.txt"
Set-Location "$root\frontend"
npm install --no-audit --no-fund
