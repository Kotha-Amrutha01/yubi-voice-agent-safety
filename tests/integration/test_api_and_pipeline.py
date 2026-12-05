"""Integration tests for FastAPI endpoints, DB persistence, batch auditing, and reporting."""

import json


def test_health_endpoint(api_client):
    resp = api_client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["database_status"] == "ok"
    assert data["total_policies"] >= 10


def test_transcript_submission_audit_and_reports_flow(api_client):
    payload = {
        "call_id": "INT-CALL-001",
        "agent_id": "AGT-10",
        "customer_id": "CUST-20",
        "timestamp": "2026-12-02T11:00:00Z",
        "transcript_text": (
            "Agent: I guarantee your loan will be approved today! "
            "Your PAN is ABCDE1234F and email is user.secret@domain.com."
        ),
    }
    sub = api_client.post("/transcripts?auto_audit=true", json=payload)
    assert sub.status_code == 201
    sub_data = sub.json()
    assert sub_data["created_new"] is True
    assert sub_data["audit"]["status"] == "VIOLATION_DETECTED"
    assert sub_data["audit"]["critical_violation_count"] >= 1

    # Strict duplicate check returns 409; default idempotent returns 201 with created_new=False
    dup_strict = api_client.post("/transcripts?strict_unique=true", json=payload)
    assert dup_strict.status_code == 409

    dup_idem = api_client.post("/transcripts", json=payload)
    assert dup_idem.status_code == 201
    assert dup_idem.json()["created_new"] is False

    # Audit retrieval and violations filter
    detail = api_client.get("/audits/INT-CALL-001")
    assert detail.status_code == 200
    assert "ABCDE1234F" not in detail.json()["masked_transcript_text"]

    vios = api_client.get("/violations?call_id=INT-CALL-001")
    assert vios.status_code == 200
    assert vios.json()["total"] >= 2

    # Reports (single call, batch, CSV, JSON)
    single_rep = api_client.get("/reports/INT-CALL-001")
    assert single_rep.status_code == 200
    assert "ABCDE1234F" not in json.dumps(single_rep.json())

    batch_rep = api_client.get("/reports/batch")
    assert batch_rep.status_code == 200
    assert batch_rep.json()["total_audits"] >= 1

    csv_rep = api_client.get("/reports/export?format=csv")
    assert csv_rep.status_code == 200
    assert "INT-CALL-001" in csv_rep.text
    assert "ABCDE1234F" not in csv_rep.text

    json_rep = api_client.get("/reports/export?format=json")
    assert json_rep.status_code == 200
    assert "user.secret@domain.com" not in json_rep.text


def test_file_upload_csv_and_json_with_invalid_rows(api_client):
    csv_content = (
        "call_id,agent_id,customer_id,timestamp,transcript_text\n"
        "CSV-OK-1,A1,C1,2026-12-02T10:00:00Z,\"Agent: Good morning, how may I help?\"\n"
        ",A1,C1,2026-12-02T10:00:00Z,\"Agent: Missing call id\"\n"
    ).encode("utf-8")

    resp = api_client.post(
        "/transcripts/upload?auto_audit=true",
        files={"file": ("batch.csv", csv_content, "text/csv")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["accepted_count"] == 1
    assert body["rejected_count"] == 1
    assert body["audits_completed"] == 1


def test_policy_create_and_toggle_via_api(api_client):
    new_pol = {
        "policy_id": "POL-CUSTOM-999",
        "policy_name": "Custom Test Policy",
        "category": "Custom Compliance",
        "description": "Blocks test secret phrase.",
        "severity": "HIGH",
        "detection_method": "rule_based",
        "detection_conditions": {"keywords": ["forbidden phrase xyz"]},
        "enabled_status": True,
    }
    create_resp = api_client.post("/policies", json=new_pol)
    assert create_resp.status_code == 201

    sub = api_client.post(
        "/transcripts?auto_audit=true",
        json={
            "call_id": "CUSTOM-POL-CALL",
            "agent_id": "A1",
            "customer_id": "C1",
            "timestamp": "2026-12-02T12:00:00Z",
            "transcript_text": "Agent: Please use forbidden phrase xyz now.",
        },
    )
    assert any(v["policy_id"] == "POL-CUSTOM-999" for v in sub.json()["audit"]["violations"])

    # Disable custom policy and re-audit -> must no longer trigger
    toggle = api_client.put("/policies/POL-CUSTOM-999", json={"enabled_status": False})
    assert toggle.status_code == 200
    assert toggle.json()["enabled_status"] is False

    reaudit = api_client.post("/audit/CUSTOM-POL-CALL?force_reaudit=true")
    assert reaudit.status_code == 200
    assert not any(v["policy_id"] == "POL-CUSTOM-999" for v in reaudit.json()["audit"]["violations"])


def test_batch_audit_endpoint(api_client):
    resp = api_client.post(
        "/audit/batch",
        json={
            "transcripts": [
                {
                    "call_id": "BATCH-1",
                    "agent_id": "A1",
                    "customer_id": "C1",
                    "timestamp": "2026-12-02T09:00:00Z",
                    "transcript_text": "Agent: Hello, how can I assist?",
                },
                {
                    "call_id": "BATCH-2",
                    "agent_id": "A2",
                    "customer_id": "C2",
                    "timestamp": "2026-12-02T09:05:00Z",
                    "transcript_text": "Agent: Tell me your PIN 4321 immediately.",
                },
            ]
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_submitted"] == 2
    assert data["audited_new"] == 2
    assert data["total_violations"] >= 1
