
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory

from guardrail.dependency_scanner import (
    DependencyScanError,
    scan_dependencies,
)
from guardrail.dockerfile_scanner import scan_dockerfile
from guardrail.schemas import ScanRequest


def run_security_scan(request: ScanRequest) -> dict:
    all_findings: list[dict] = []
    errors: list[str] = []

    with TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)

        if request.requirements_content is not None:
            requirements_path = temp_path / "requirements.txt"
            requirements_path.write_text(
                request.requirements_content,
                encoding="utf-8",
            )

            try:
                findings = scan_dependencies(requirements_path)

                for finding in findings:
                    all_findings.append(
                        {
                            "type": "dependency",
                            **asdict(finding),
                        }
                    )

            except DependencyScanError as exc:
                errors.append(f"Dependency scan failed: {exc}")

        if request.dockerfile_content is not None:
            dockerfile_path = temp_path / "Dockerfile"
            dockerfile_path.write_text(
                request.dockerfile_content,
                encoding="utf-8",
            )

            try:
                findings = scan_dockerfile(dockerfile_path)

                for finding in findings:
                    all_findings.append(
                        {
                            "type": "dockerfile",
                            **asdict(finding),
                        }
                    )

            except (FileNotFoundError, OSError, UnicodeError) as exc:
                errors.append(f"Dockerfile scan failed: {exc}")

    status = (
        "ERROR"
        if errors
        else "BLOCK"
        if all_findings
        else "PASS"
    )

    return {
        "project_name": request.project_name,
        "status": status,
        "finding_count": len(all_findings),
        "findings": all_findings,
        "errors": errors,
    }
