"""HTTP client connecting the Streamlit dashboard to the FastAPI backend."""

from typing import Any

import httpx


class DashboardApiClient:
    """Thin REST client for communicating with the FastAPI audit service."""

    def __init__(self, base_url: str, timeout: float = 20.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def health(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/health")
            r.raise_for_status()
            return r.json()

    def get_metrics(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/audits/metrics")
            r.raise_for_status()
            return r.json()

    def submit_transcript(self, payload: dict[str, Any], auto_audit: bool = True) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.post(
                f"{self.base_url}/transcripts",
                params={"auto_audit": str(auto_audit).lower()},
                json=payload,
            )
            r.raise_for_status()
            return r.json()

    def upload_file(self, filename: str, content: bytes, auto_audit: bool = True) -> dict[str, Any]:
        with httpx.Client(timeout=60.0) as client:
            r = client.post(
                f"{self.base_url}/transcripts/upload",
                params={"auto_audit": str(auto_audit).lower()},
                files={"file": (filename, content)},
            )
            r.raise_for_status()
            return r.json()

    def list_audits(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        clean = {k: v for k, v in (params or {}).items() if v not in (None, "")}
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/audits", params=clean)
            r.raise_for_status()
            return r.json()

    def get_audit_detail(self, call_id: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/audits/{call_id}")
            r.raise_for_status()
            return r.json()

    def list_policies(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/policies")
            r.raise_for_status()
            return r.json()

    def update_policy(self, policy_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.put(f"{self.base_url}/policies/{policy_id}", json=updates)
            r.raise_for_status()
            return r.json()

    def export_report(self, fmt: str = "csv", params: dict[str, Any] | None = None) -> bytes:
        clean = {k: v for k, v in (params or {}).items() if v not in (None, "")}
        clean["format"] = fmt
        with httpx.Client(timeout=30.0) as client:
            r = client.get(f"{self.base_url}/reports/export", params=clean)
            r.raise_for_status()
            return r.content

    def get_batch_report(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/reports/batch")
            r.raise_for_status()
            return r.json()

    def get_single_call_report(self, call_id: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/reports/{call_id}")
            r.raise_for_status()
            return r.json()
