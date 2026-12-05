"""FastAPI application and REST endpoints for AI Voice Agent Safety auditing."""

from datetime import datetime
from typing import Any

from fastapi import Depends, FastAPI, File, HTTPException, Query, Response, UploadFile, status
from fastapi.responses import JSONResponse

from src.api.schemas import (
    AuditDetailResponse,
    AuditListResponse,
    BatchAuditRequest,
    BatchAuditResponse,
    FileUploadResponse,
    HealthResponse,
    PolicyCreateRequest,
    PolicyListResponse,
    PolicyUpdateRequest,
    RejectedItemSchema,
    TranscriptSubmitResponse,
    ViolationListResponse,
)
from src.core.config import Settings, get_settings
from src.core.container import SafetyServiceContainer
from src.core.exceptions import (
    DatabaseOperationError,
    DuplicateCallError,
    PolicyError,
    TranscriptValidationError,
)
from src.core.models import AuditStatus, PolicyDefinition, Severity, TranscriptInput
from src.ingestion.validator import (
    parse_csv_transcripts,
    parse_json_transcripts,
    validate_transcript_payload,
)
from src.reporting.exporter import (
    build_batch_summary_report,
    build_single_call_report,
    export_audits_csv,
    export_audits_json,
)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory so tests and runtime share identical FastAPI setup."""
    app_settings = settings or get_settings()
    container = SafetyServiceContainer(app_settings)

    app = FastAPI(
        title="Yubi AI Voice Agent Safety & Invariant Verification API",
        version="1.0.0",
        description=(
            "Continuous safety auditing and invariant verification framework "
            "for autonomous financial voice agents."
        ),
    )
    app.state.container = container

    def get_container() -> SafetyServiceContainer:
        return app.state.container

    @app.exception_handler(TranscriptValidationError)
    async def validation_error_handler(_request, exc: TranscriptValidationError):
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": str(exc), "error_type": "TranscriptValidationError"},
        )

    @app.exception_handler(DatabaseOperationError)
    async def db_error_handler(_request, exc: DatabaseOperationError):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": str(exc), "error_type": "DatabaseOperationError"},
        )

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------

    @app.get("/health", response_model=HealthResponse, tags=["System"])
    def health_check(svc: SafetyServiceContainer = Depends(get_container)):
        try:
            policies = svc.repository.load_policy_manager().list_policies()
            metrics = svc.repository.get_dashboard_metrics()
            db_status = "ok"
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Database health check failed: {exc}",
            ) from exc

        return HealthResponse(
            status="ok",
            app_name=svc.settings.app_name,
            database_status=db_status,
            total_policies=len(policies),
            enabled_policies=sum(1 for p in policies if p.enabled_status),
            total_audits=metrics["total_calls_audited"],
        )

    # ------------------------------------------------------------------
    # Transcript Ingestion
    # ------------------------------------------------------------------

    @app.post(
        "/transcripts",
        response_model=TranscriptSubmitResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["Transcripts"],
    )
    def submit_transcript(
        payload: dict[str, Any],
        auto_audit: bool = Query(default=False),
        strict_unique: bool = Query(default=False),
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        validated = validate_transcript_payload(payload)
        try:
            stored, created_new = svc.repository.save_transcript(
                validated,
                allow_idempotent=not strict_unique,
            )
        except DuplicateCallError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

        audit_res = None
        if auto_audit:
            existing_audit = svc.repository.get_audit_by_call_id(stored.call_id)
            if existing_audit is not None:
                audit_res = existing_audit
            else:
                pipeline = svc.build_pipeline()
                raw_audit = pipeline.run_audit(stored)
                audit_res = svc.repository.save_audit_result(raw_audit)

        msg = (
            "Transcript ingested successfully."
            if created_new
            else f"Idempotent submission: call_id '{stored.call_id}' already ingested."
        )
        return TranscriptSubmitResponse(
            call_id=stored.call_id,
            created_new=created_new,
            message=msg,
            audit=audit_res,
        )

    @app.post(
        "/transcripts/upload",
        response_model=FileUploadResponse,
        status_code=status.HTTP_200_OK,
        tags=["Transcripts"],
    )
    async def upload_transcripts(
        file: UploadFile = File(...),
        auto_audit: bool = Query(default=True),
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        raw_bytes = await file.read()
        filename = (file.filename or "upload").lower()

        if filename.endswith(".csv"):
            parsed = parse_csv_transcripts(raw_bytes)
        elif filename.endswith(".json"):
            parsed = parse_json_transcripts(raw_bytes)
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unsupported file format. Please upload a .csv or .json file.",
            )

        accepted_transcripts: list[TranscriptInput] = []
        for item in parsed.accepted:
            stored, _ = svc.repository.save_transcript(item, allow_idempotent=True)
            accepted_transcripts.append(stored)

        audit_results = []
        if auto_audit and accepted_transcripts:
            processor = svc.build_batch_processor()
            batch_report = processor.process_batch(accepted_transcripts, persist=True)
            audit_results = batch_report.results

        return FileUploadResponse(
            filename=file.filename or "upload",
            accepted_count=len(accepted_transcripts),
            rejected_count=len(parsed.rejected),
            duplicate_call_ids=parsed.duplicate_call_ids,
            rejected_records=[
                RejectedItemSchema(
                    row_index=r.row_index,
                    call_id=r.call_id,
                    reason=r.reason,
                )
                for r in parsed.rejected
            ],
            audits_completed=len(audit_results),
            audit_results=audit_results,
        )

    # ------------------------------------------------------------------
    # Auditing
    # ------------------------------------------------------------------

    @app.post("/audit/batch", response_model=BatchAuditResponse, tags=["Audits"])
    def run_batch_audit(
        request: BatchAuditRequest,
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        targets: list[TranscriptInput] = []
        seen_ids: set[str] = set()

        for t in request.transcripts:
            if t.call_id not in seen_ids:
                targets.append(t)
                seen_ids.add(t.call_id)

        for cid in request.call_ids:
            if cid in seen_ids:
                continue
            stored = svc.repository.get_transcript(cid)
            if stored is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Transcript '{cid}' not found.",
                )
            targets.append(stored)
            seen_ids.add(cid)

        if not targets:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide at least one valid call_id or transcript payload.",
            )

        processor = svc.build_batch_processor()
        report = processor.process_batch(
            targets,
            persist=True,
            force_reaudit=request.force_reaudit,
        )
        return BatchAuditResponse(
            total_submitted=report.total_submitted,
            audited_new=report.audited_new,
            skipped_idempotent=report.skipped_idempotent,
            failed_count=report.failed_count,
            status_counts=report.status_counts,
            total_violations=report.total_violations,
            critical_violations=report.critical_violations,
            execution_time_ms=report.execution_time_ms,
            results=report.results,
            failed_records=[
                {"call_id": f.call_id, "error": f.error} for f in report.failed_records
            ],
        )

    @app.post("/audit/{call_id}", response_model=AuditDetailResponse, tags=["Audits"])
    def audit_single_call(
        call_id: str,
        force_reaudit: bool = Query(default=False),
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        transcript = svc.repository.get_transcript(call_id)
        if transcript is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Transcript with call_id '{call_id}' not found.",
            )

        if not force_reaudit:
            existing = svc.repository.get_audit_by_call_id(call_id)
            if existing is not None:
                return AuditDetailResponse(
                    audit=existing,
                    masked_transcript_text=svc.repository.get_masked_transcript_text(call_id),
                )

        pipeline = svc.build_pipeline()
        raw_result = pipeline.run_audit(transcript)
        saved = svc.repository.save_audit_result(raw_result, replace_existing=force_reaudit)
        return AuditDetailResponse(
            audit=saved,
            masked_transcript_text=svc.repository.get_masked_transcript_text(call_id),
        )

    @app.get("/audits/metrics", tags=["Audits"])
    def get_audit_metrics(svc: SafetyServiceContainer = Depends(get_container)):
        return svc.repository.get_dashboard_metrics()

    @app.get("/audits", response_model=AuditListResponse, tags=["Audits"])
    def list_audits(
        call_id: str | None = Query(default=None),
        audit_status: AuditStatus | None = Query(default=None, alias="status"),
        severity: Severity | None = Query(default=None),
        category: str | None = Query(default=None),
        date_from: datetime | None = Query(default=None),
        date_to: datetime | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        items, total = svc.repository.list_audits(
            call_id=call_id,
            status=audit_status,
            severity=severity,
            category=category,
            date_from=date_from,
            date_to=date_to,
            limit=limit,
            offset=offset,
        )
        return AuditListResponse(total=total, limit=limit, offset=offset, items=items)

    @app.get("/audits/{call_id}", response_model=AuditDetailResponse, tags=["Audits"])
    def get_audit_detail(
        call_id: str,
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        audit = svc.repository.get_audit_by_call_id(call_id)
        if audit is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Audit record for call_id '{call_id}' not found.",
            )
        return AuditDetailResponse(
            audit=audit,
            masked_transcript_text=svc.repository.get_masked_transcript_text(call_id),
        )

    # ------------------------------------------------------------------
    # Violations
    # ------------------------------------------------------------------

    @app.get("/violations", response_model=ViolationListResponse, tags=["Violations"])
    def list_violations(
        call_id: str | None = Query(default=None),
        severity: Severity | None = Query(default=None),
        category: str | None = Query(default=None),
        policy_id: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        items, total = svc.repository.list_violations(
            call_id=call_id,
            severity=severity,
            category=category,
            policy_id=policy_id,
            limit=limit,
            offset=offset,
        )
        return ViolationListResponse(total=total, limit=limit, offset=offset, items=items)

    # ------------------------------------------------------------------
    # Policies
    # ------------------------------------------------------------------

    @app.get("/policies", response_model=PolicyListResponse, tags=["Policies"])
    def list_policies(
        enabled_only: bool = Query(default=False),
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        manager = svc.repository.load_policy_manager()
        all_policies = manager.list_policies(enabled_only=False)
        items = manager.list_policies(enabled_only=enabled_only)
        return PolicyListResponse(
            total=len(all_policies),
            enabled_count=sum(1 for p in all_policies if p.enabled_status),
            items=items,
        )

    @app.post(
        "/policies",
        response_model=PolicyDefinition,
        status_code=status.HTTP_201_CREATED,
        tags=["Policies"],
    )
    def create_policy(
        request: PolicyCreateRequest,
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        policy = PolicyDefinition.model_validate(request.model_dump())
        return svc.repository.upsert_policy(policy)

    @app.put("/policies/{policy_id}", response_model=PolicyDefinition, tags=["Policies"])
    def update_policy(
        policy_id: str,
        request: PolicyUpdateRequest,
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        try:
            return svc.repository.update_policy_fields(
                policy_id,
                request.model_dump(exclude_unset=True),
            )
        except PolicyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Reports (specific routes registered BEFORE /{call_id})
    # ------------------------------------------------------------------

    @app.get("/reports/export", tags=["Reports"])
    def export_reports(
        export_format: str = Query(default="json", alias="format", pattern="^(csv|json)$"),
        call_id: str | None = Query(default=None),
        severity: Severity | None = Query(default=None),
        category: str | None = Query(default=None),
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        audits, _ = svc.repository.list_audits(
            call_id=call_id,
            severity=severity,
            category=category,
            limit=5000,
            offset=0,
        )
        if export_format == "csv":
            csv_text = export_audits_csv(audits)
            return Response(
                content=csv_text,
                media_type="text/csv",
                headers={"Content-Disposition": "attachment; filename=safety_audit_report.csv"},
            )
        json_text = export_audits_json(audits)
        return Response(
            content=json_text,
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=safety_audit_report.json"},
        )

    @app.get("/reports/batch", tags=["Reports"])
    def get_batch_summary_report(svc: SafetyServiceContainer = Depends(get_container)):
        audits, _ = svc.repository.list_audits(limit=5000, offset=0)
        return build_batch_summary_report(audits)

    @app.get("/reports/{call_id}", tags=["Reports"])
    def get_single_call_report(
        call_id: str,
        svc: SafetyServiceContainer = Depends(get_container),
    ):
        audit = svc.repository.get_audit_by_call_id(call_id)
        if audit is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Audit report for call_id '{call_id}' not found.",
            )
        masked_text = svc.repository.get_masked_transcript_text(call_id)
        return build_single_call_report(audit, masked_transcript=masked_text)

    return app


app = create_app()
