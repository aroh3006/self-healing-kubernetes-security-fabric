# Starts the dashboard on http://127.0.0.1:5173. It proxies /api to port 8000.
$root = Split-Path -Parent $PSScriptRoot
Set-Location "$root\frontend"
npm run dev -- --host 127.0.0.1
