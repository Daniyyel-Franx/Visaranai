"""Forensic log ingestion routes (Sysmon, auditd, SSH auth.log, Zeek, Windows logs).

Parses raw log events into OCSF-compatible dictionaries and pipes them
into the live detection and graph pipeline with source="live".
"""
from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlmodel import Session, desc, select

from ..database import get_session
from ..models import IgnoredLogRecord
from ..schemas import IgnoredRecordSummary, IngestResponse, RawIngestRequest
from ..services import ingest_extractor, pipeline

router = APIRouter(prefix="/api/ingest", tags=["ingest"])


def _persist_and_respond(
    session: Session,
    *,
    source_type: str,
    site_id: str,
    extraction: ingest_extractor.ExtractionResult,
) -> IngestResponse:
    run_id = f"ING-{uuid.uuid4().hex[:10]}"
    site = (site_id or "").strip() or "site-unknown"

    for ign in extraction.ignored_records:
        session.add(
            IgnoredLogRecord(
                ingest_run_id=run_id,
                source_type=source_type,
                site_id=site,
                line_number=ign.get("line_number"),
                reason=ign.get("reason", ""),
                raw_line=ign.get("raw", ""),
                source="live",
            )
        )
    if extraction.ignored_records:
        session.commit()

    ignored_summaries = [
        IgnoredRecordSummary(
            line_number=ign.get("line_number"),
            reason=ign.get("reason", ""),
            raw=ign.get("raw", ""),
        )
        for ign in extraction.ignored_records[:50]
    ]

    parsed_count = len(extraction.parsed_events)
    ignored_count = len(extraction.ignored_records)
    rejected_count = len(extraction.errors)

    if extraction.total_examined == 0:
        return IngestResponse(
            source_type=source_type,
            total_examined=0,
            parsed=0,
            ingested=0,
            duplicates=0,
            ignored=0,
            rejected=0,
            errors=extraction.errors or ["No records provided"],
            ignored_records=[],
            status="no_data",
        )

    if not extraction.parsed_events:
        status = "no_target_events" if (ignored_count > 0 and rejected_count == 0) else "error"
        return IngestResponse(
            source_type=source_type,
            total_examined=extraction.total_examined,
            parsed=0,
            ingested=0,
            duplicates=0,
            ignored=ignored_count,
            rejected=rejected_count,
            errors=extraction.errors,
            ignored_records=ignored_summaries,
            status=status,
        )

    res = pipeline.ingest_events(session, extraction.parsed_events, source="live")
    status = "success" if rejected_count == 0 else "partial"

    return IngestResponse(
        source_type=source_type,
        total_examined=extraction.total_examined,
        parsed=parsed_count,
        ingested=res.get("ingested", 0),
        duplicates=res.get("duplicates", 0),
        ignored=ignored_count,
        rejected=rejected_count,
        errors=extraction.errors,
        ignored_records=ignored_summaries,
        incident_id=res.get("incident_id"),
        status=status,
    )


@router.post("/raw", response_model=IngestResponse)
def ingest_raw(
    req: RawIngestRequest,
    session: Session = Depends(get_session),
) -> IngestResponse:
    if not req.records:
        return IngestResponse(
            source_type=req.source_type,
            total_examined=0,
            parsed=0,
            ingested=0,
            duplicates=0,
            ignored=0,
            rejected=0,
            errors=["No records provided"],
            status="no_data",
        )

    extraction = ingest_extractor.extract_and_parse_records(
        req.records,
        source_type=req.source_type,
        site_id=req.site_id,
        collection_year=req.collection_year,
    )
    return _persist_and_respond(
        session,
        source_type=req.source_type,
        site_id=req.site_id,
        extraction=extraction,
    )


@router.post("/file", response_model=IngestResponse)
async def ingest_file(
    file: UploadFile = File(...),
    source_type: str = Form(...),
    site_id: str = Form("site-unknown"),
    collection_year: int | None = Form(None),
    session: Session = Depends(get_session),
) -> IngestResponse:
    # Bounded chunked read to avoid unbounded memory allocation
    chunks: list[bytes] = []
    total_bytes = 0
    chunk_size = 1024 * 1024
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > ingest_extractor.MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size of {ingest_extractor.MAX_UPLOAD_BYTES // (1024 * 1024)} MB",
            )
        chunks.append(chunk)
    content = b"".join(chunks)

    try:
        extraction = ingest_extractor.extract_and_parse_file_bytes(
            content,
            filename=file.filename or "",
            source_type=source_type,
            site_id=site_id,
            collection_year=collection_year,
        )
    except ValueError as e:
        return IngestResponse(
            source_type=source_type,
            total_examined=1,
            parsed=0,
            ingested=0,
            duplicates=0,
            ignored=0,
            rejected=1,
            errors=[str(e)],
            status="error",
        )

    return _persist_and_respond(
        session,
        source_type=source_type,
        site_id=site_id,
        extraction=extraction,
    )


@router.get("/ignored")
def list_ignored_records(
    limit: int = Query(100, ge=1, le=500),
    source_type: str | None = Query(None),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    """Inspect intentionally ignored raw log lines preserved during live ingestion."""
    q = select(IgnoredLogRecord).order_by(desc(IgnoredLogRecord.id))
    if source_type:
        q = q.where(IgnoredLogRecord.source_type == source_type)
    rows = session.exec(q.limit(limit)).all()
    return {
        "items": [
            {
                "id": r.id,
                "ingest_run_id": r.ingest_run_id,
                "source_type": r.source_type,
                "site_id": r.site_id,
                "line_number": r.line_number,
                "reason": r.reason,
                "raw_line": r.raw_line,
                "created_at": r.created_at,
            }
            for r in rows
        ],
        "total": len(rows),
    }
