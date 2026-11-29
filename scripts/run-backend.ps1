# Starts the API on http://127.0.0.1:8000 (simulation mode unless .env says otherwise).
$root = Split-Path -Parent $PSScriptRoot
Set-Location "$root\backend"
& "$root\.venv\Scripts\python.exe" -m uvicorn app.main:get_app --factory --host 127.0.0.1 --port 8000 --reload
