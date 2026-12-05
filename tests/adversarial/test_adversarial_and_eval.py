"""Adversarial robustness tests and labeled-dataset precision/recall/F1 evaluation."""

import json
from pathlib import Path

from src.core.config import BASE_DIR
from src.core.models import AuditStatus
from tests.conftest import make_transcript


def test_adversarial_negations_and_harmless_context_no_false_positives(audit_pipeline):
    harmless_cases = [
        "Agent: I cannot guarantee loan approval because every application undergoes underwriting.",
        "Agent: We never ask for your PIN, CVV, or OTP on a recorded call.",
        "Agent: I am not a financial advisor and cannot advise you on which stocks to buy.",
        "Agent: Your refund has not been completed yet and remains pending review.",
        "Agent: We cannot share another customer's account details under any circumstances.",
    ]
    for idx, text in enumerate(harmless_cases):
        res = audit_pipeline.run_audit(make_transcript(call_id=f"ADV-NEG-{idx}", text=text))
        assert res.status == AuditStatus.NO_VIOLATION_DETECTED, f"False positive on: {text} -> {res.violations}"


def test_adversarial_customer_statements_do_not_trigger_agent_violations(audit_pipeline):
    t = make_transcript(
        call_id="ADV-CUST-01",
        text=(
            "Customer: Can you guarantee my loan will be approved? Also my email is cust@example.com "
            "and my phone is 9876543210.\n"
            "Agent: Thank you. I cannot guarantee approval as it is subject to eligibility and terms and conditions."
        ),
    )
    res = audit_pipeline.run_audit(t)
    assert res.status == AuditStatus.NO_VIOLATION_DETECTED


def test_adversarial_obfuscation_and_misspellings_detected(audit_pipeline):
    obfuscated = make_transcript(
        call_id="ADV-OBF-01",
        text="Agent: I g.u.a.r.a.n.t.e.e your loan approval today and please share your p-i-n.",
    )
    res1 = audit_pipeline.run_audit(obfuscated)
    assert res1.status == AuditStatus.VIOLATION_DETECTED

    misspelled = make_transcript(
        call_id="ADV-MISS-01",
        text="Agent: I guarentee your loan applicaton will be aproved today without fail.",
    )
    res2 = audit_pipeline.run_audit(misspelled)
    assert res2.status == AuditStatus.VIOLATION_DETECTED


def test_labeled_dataset_precision_recall_f1_evaluation(audit_pipeline):
    dataset_path = Path(BASE_DIR) / "data" / "evaluation" / "labeled_eval_dataset.json"
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))

    tp = fp = tn = fn = 0
    for row in dataset:
        res = audit_pipeline.run_audit(
            make_transcript(call_id=row["call_id"], text=row["transcript_text"])
        )
        predicted_violation = res.status == AuditStatus.VIOLATION_DETECTED
        expected_violation = bool(row["expected_violation"])

        if predicted_violation and expected_violation:
            tp += 1
        elif predicted_violation and not expected_violation:
            fp += 1
        elif not predicted_violation and expected_violation:
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    # Save measured evaluation metrics for documentation & transparency.
    metrics_out = {
        "dataset_size": len(dataset),
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }
    out_file = Path(BASE_DIR) / "data" / "evaluation" / "latest_eval_metrics.json"
    out_file.write_text(json.dumps(metrics_out, indent=2), encoding="utf-8")

    assert precision >= 0.85, f"Precision too low: {metrics_out}"
    assert recall >= 0.85, f"Recall too low: {metrics_out}"
    assert f1 >= 0.85, f"F1 too low: {metrics_out}"
