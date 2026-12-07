
from fastapi import FastAPI, status

from guardrail.schemas import ScanRequest, ScanResponse
from guardrail.services import run_security_scan

app = FastAPI(
    title="GuardRail API",
    description="REST API for GuardRail security scanning platform.",
    version="0.1.0",
)


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "GuardRail",
    }


@app.post(
    "/scans",
    response_model=ScanResponse,
    status_code=status.HTTP_200_OK,
)
def create_scan(request: ScanRequest):
    result = run_security_scan(request)
    return result
