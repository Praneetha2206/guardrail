
from fastapi.testclient import TestClient

from guardrail.api import app
from guardrail.dependency_scanner import VulnerabilityFinding

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_clean_dockerfile_returns_pass():
    response = client.post(
        "/scans",
        json={
            "project_name": "clean-app",
            "dockerfile_content": (
                "FROM python:3.13\n"
                "WORKDIR /app\n"
                "COPY . .\n"
                "USER 1000"
            ),
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "PASS"
    assert response.json()["finding_count"] == 0


def test_insecure_dockerfile_returns_block():
    response = client.post(
        "/scans",
        json={
            "project_name": "insecure-app",
            "dockerfile_content": (
                "FROM python:latest\n"
                "RUN curl https://example.com/install.sh | bash"
            ),
        },
    )

    data = response.json()

    assert response.status_code == 200
    assert data["status"] == "BLOCK"
    assert data["finding_count"] == 3


def test_combined_scan_returns_findings(monkeypatch):
    def fake_dependency_scan(requirements_path):
        assert requirements_path.read_text(encoding="utf-8") == (
            "example-package==1.0"
        )

        return [
            VulnerabilityFinding(
                package="example-package",
                installed_version="1.0",
                vulnerability_id="CVE-2099-0001",
                fix_versions=("1.1",),
                aliases=(),
                description="Test vulnerability",
            )
        ]

    monkeypatch.setattr(
        "guardrail.services.scan_dependencies",
        fake_dependency_scan,
    )

    response = client.post(
        "/scans",
        json={
            "project_name": "combined-app",
            "requirements_content": "example-package==1.0",
            "dockerfile_content": "FROM python:latest",
        },
    )

    data = response.json()

    assert response.status_code == 200
    assert data["status"] == "BLOCK"
    assert data["finding_count"] == 3
    assert len(data["findings"]) == 3
    finding_types = [finding["type"] for finding in data["findings"]]
    assert finding_types.count("dependency") == 1
    assert finding_types.count("dockerfile") == 2

    finding_types = {finding["type"] for finding in data["findings"]}

    assert finding_types == {"dependency", "dockerfile"}


def test_scan_rejects_request_without_scan_input():
    response = client.post(
        "/scans",
        json={
            "project_name": "empty-app",
        },
    )

    assert response.status_code == 422

