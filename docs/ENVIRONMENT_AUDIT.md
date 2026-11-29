# Environment Audit

Taken at the start of the work on the development machine.

## Machine

| Item | Value |
|---|---|
| OS | Windows 11 Home Single Language 10.0.26200 |
| CPU | 12 logical cores |
| RAM | 7.3 GB total. About 0.7 GB free at audit time |
| Disk D: | About 295 GB used and 6.4 GB free |

## Tools found

| Tool | Version or state |
|---|---|
| Python | 3.12.6 |
| Node.js | 22.14.0 |
| npm | 10.9.2 |
| Git | 2.53.0 |
| Docker CLI | Present. The daemon was not running (pipe not found) |
| kubectl | Present (bundled with Docker Desktop) |
| WSL | Present with distributions `Ubuntu` and `docker-desktop` |
| kind | Missing |
| minikube | Missing |
| Helm | Missing |

## Repository

Freshly cloned to `D:\self-healing-kubernetes-security-fabric`. It contained only a README, a `.gitignore` and the initial commit on `main`. Remote `origin` points at the GitHub repository. No Git configuration was changed.

## Limits

- Free RAM is too low to run Docker Desktop with a kind cluster next to the dev servers.
- No cluster was available. Real cluster code could not be tested live.
- Free disk on D: is limited. The Python venv and `node_modules` were kept inside the repository on D: and both are git-ignored.

## Recommended development mode

Simulation mode with the in-memory cluster. The backend uses SQLite. The frontend uses the Vite dev server with a proxy to the backend. This setup ran comfortably within the memory available.

## Missing dependencies and what they block

| Missing | Blocks |
|---|---|
| Running Docker daemon | Container images, Compose, kind |
| kind or minikube | Live adapter tests, live Falco and Tetragon |
| Helm | Rendering the chart |
| Playwright browsers | Browser end-to-end tests (not installed to save disk and RAM) |
