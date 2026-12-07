# GuardRail

GuardRail is a policy-driven DevSecOps security gate built in Python. It scans Python dependencies for known vulnerabilities and checks Dockerfiles for selected security misconfigurations.

GuardRail provides both a command-line interface (CLI) and a REST API, allowing security checks to be integrated into local development workflows and automated systems.

The goal is to identify security issues early and provide clear, machine-readable results that can be used in development and CI workflows.

## Features

- **Dependency vulnerability scanning:** Integrates with `pip-audit` to identify known vulnerabilities in dependencies listed in a requirements file.
- **Dockerfile security checks:** Detects selected insecure configuration patterns.
- **REST API:** Provides HTTP endpoints for submitting security scan requests and retrieving structured scan results.
- **Combined scanning:** Supports dependency and Dockerfile scanning in a single API request.
- **Security findings:** Reports rule identifiers, severity, messages, and relevant line numbers where available.
- **JSON reports:** Exports CLI scan results for further processing.
- **Exit codes:** Supports automated decisions based on CLI scan outcomes.
- **Automated quality checks:** Uses pytest, Ruff, and GitHub Actions.

## Security rules

| Rule | Severity | Description |
|---|---|---|
| GR001 | HIGH | Detects build stages without a `USER` instruction and explicit root-user configuration. |
| GR002 | MEDIUM | Detects image references using the mutable `latest` tag. |
| GR003 | HIGH | Detects `RUN` commands that pipe `curl` or `wget` output into `sh` or `bash`. |

These are static checks for selected patterns, not a complete Dockerfile security analysis.

Dependency findings are provided by `pip-audit` and the vulnerability data it uses.

## Requirements

- Python 3.13 or later
- pip
- Internet access for dependency vulnerability database lookups

## Installation

Clone the repository and enter its directory:

```bash
git clone https://github.com/Praneetha2206/guardrail.git
cd guardrail
```

Create and activate a virtual environment.

Windows PowerShell:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Linux or macOS:

```bash
python3.13 -m venv .venv
source .venv/bin/activate
```

Install GuardRail and its development tools:

```bash
python -m pip install -e ".[dev]"
```

To install the REST API dependencies as well:

```bash
python -m pip install -e ".[dev,api]"
```

Verify the CLI installation:

```bash
guardrail --version
guardrail --help
```

## CLI usage

### Scan a Dockerfile

```bash
guardrail scan --dockerfile tests/fixtures/clean/Dockerfile
```

Scan a Dockerfile containing known test violations:

```bash
guardrail scan --dockerfile tests/fixtures/misconfigured/Dockerfile
```

### Scan Python dependencies

Scan a requirements file:

```bash
guardrail scan --requirements requirements.txt
```

The requirements file must exist. GuardRail invokes `pip-audit` to check the listed dependencies.

### Generate a JSON report

Dockerfile scan:

```bash
guardrail scan \
  --dockerfile tests/fixtures/misconfigured/Dockerfile \
  --json-report reports/dockerfile-scan.json
```

Dependency scan:

```bash
guardrail scan \
  --requirements requirements.txt \
  --json-report reports/dependency-scan.json
```

On Windows PowerShell, these commands can also be entered on one line.

The parent directory for a report must already exist. For example, create it with:

```powershell
New-Item -ItemType Directory -Force reports
```

### Example JSON report

A clean scan produces a report similar to:

```json
{
  "tool": "GuardRail",
  "status": "PASS",
  "finding_count": 0,
  "findings": []
}
```

When findings are detected, the report includes details for each finding. Dependency findings and Dockerfile findings use different fields appropriate to their scanners.

## REST API

GuardRail provides a REST API built with FastAPI.

### Start the API server

Install the API dependencies:

```bash
python -m pip install -e ".[dev,api]"
```

Start the development server:

```bash
python -m uvicorn guardrail.api:app --reload
```

The API is available at:

```text
http://127.0.0.1:8000
```

Interactive API documentation is available through Swagger UI:

```text
http://127.0.0.1:8000/docs
```

### Available endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Checks API health. |
| POST | `/scans` | Submits a security scan request. |

### Health check

Request:

```http
GET /health
```

Example response:

```json
{
  "status": "healthy",
  "service": "GuardRail"
}
```

### Submit a dependency scan

Request:

```http
POST /scans
```

Example JSON body:

```json
{
  "project_name": "my-python-app",
  "requirements_content": "urllib3==2.8.0"
}
```

The API scans the submitted requirements content and returns the security findings.

### Submit a Dockerfile scan

Example JSON body:

```json
{
  "project_name": "my-docker-app",
  "dockerfile_content": "FROM python:latest\nRUN curl https://example.com/install.sh | bash"
}
```

The API checks the submitted Dockerfile content against the implemented security rules.

### Submit a combined scan

Both scan inputs can be provided in a single request:

```json
{
  "project_name": "combined-security-test",
  "requirements_content": "urllib3==2.8.0",
  "dockerfile_content": "FROM python:latest\nRUN curl https://example.com/install.sh | bash"
}
```

GuardRail executes both scanners and aggregates their findings into one response.

### Example API response

A completed scan with findings returns a response similar to:

```json
{
  "project_name": "combined-security-test",
  "status": "BLOCK",
  "finding_count": 3,
  "findings": [
    {
      "type": "dockerfile",
      "rule_id": "GR002",
      "message": "Image uses the mutable 'latest' tag: python:latest.",
      "line_number": 1,
      "severity": "MEDIUM"
    }
  ],
  "errors": []
}
```

The example shows the response structure; actual findings depend on the submitted scan inputs.

### API response semantics

| HTTP status | Meaning |
|---|---|
| `200` | Scan request was processed. The security result can be `PASS`, `BLOCK`, or `ERROR`. |
| `422` | Request validation failed, such as when no scan input is provided. |

The GuardRail security decision is separate from the HTTP response status. An HTTP `200` response with a `BLOCK` result means the scan completed successfully but detected security violations.

## CLI exit codes

| Exit code | Meaning |
|---|---|
| `0` | Scan completed with no findings (`PASS`). |
| `1` | Findings were detected (`BLOCK`). |
| `2` | A scan or report-generation error occurred (`ERROR`). |

These exit codes allow GuardRail to be used as a security gate in automated workflows.

## Development and testing

Install the development dependencies:

```bash
python -m pip install -e ".[dev,api]"
```

Run the complete test suite:

```bash
python -m pytest -v
```

Run Ruff:

```bash
python -m ruff check .
```

The automated tests cover:

- CLI behavior and exit conditions.
- Dependency vulnerability scanning.
- Dockerfile security rules.
- JSON reporting.
- REST API health checks and scan requests.
- Combined scanning and request validation.

GitHub Actions runs tests and lint checks on pushes and pull requests targeting `main`.

## Project structure

```text
guardrail/
├── .github/
│   └── workflows/
│       └── ci.yml
├── src/
│   └── guardrail/
│       ├── __init__.py
│       ├── api.py
│       ├── cli.py
│       ├── dependency_scanner.py
│       ├── dockerfile_scanner.py
│       ├── reporting.py
│       ├── schemas.py
│       └── services.py
├── tests/
│   ├── fixtures/
│   ├── test_api.py
│   ├── test_cli.py
│   ├── test_dependency_scanner.py
│   ├── test_dockerfile_scanner.py
│   └── test_reporting.py
├── policies/
├── docs/
├── .env.example
├── .gitignore
├── pyproject.toml
└── README.md
```

## Limitations

- Dockerfile checks use static pattern matching and do not fully interpret Dockerfile syntax.
- The scanner does not resolve every possible username or UID to determine whether it represents root.
- Dependency results depend on the vulnerability information available to `pip-audit` at scan time.
- The REST API currently processes scans synchronously.
- Scan history is not persisted in a database yet.
- A clean scan means no findings were detected by the implemented checks; it does not guarantee that an application or container is secure.
- GuardRail is an early-stage project and is not a replacement for a comprehensive security assessment.

## Roadmap

Planned improvements include:

- PostgreSQL integration for persistent scan history.
- API endpoints for retrieving previous scan results.
- Additional Dockerfile security policies.
- Security checks for GitHub Actions workflow files.
- Improved finding deduplication and reporting.

## License

No license has been specified yet. Check the repository for a license file before reusing or redistributing this project.