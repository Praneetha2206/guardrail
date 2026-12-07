
from typing import Any

from pydantic import BaseModel, Field, model_validator


class ScanRequest(BaseModel):
    project_name: str = Field(min_length=1, max_length=100)
    requirements_content: str | None = None
    dockerfile_content: str | None = None

    @model_validator(mode="after")
    def validate_scan_inputs(self):
        if (
            self.requirements_content is None
            and self.dockerfile_content is None
        ):
            raise ValueError(
                "At least one scan input must be provided."
            )

        if self.requirements_content == "":
            raise ValueError("Requirements content cannot be empty.")

        if self.dockerfile_content == "":
            raise ValueError("Dockerfile content cannot be empty.")

        return self


class ScanResponse(BaseModel):
    project_name: str
    status: str
    finding_count: int
    findings: list[dict[str, Any]]
    errors: list[str]
