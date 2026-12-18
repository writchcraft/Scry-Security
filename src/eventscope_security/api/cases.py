"""Group alerts without rewriting their statuses or historical reports."""

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update

from eventscope_security.database.models import AlertRecord, CaseAlert, CaseRecord


class Note(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    analyst: str = Field(min_length=1, max_length=100)
    note: str = Field(min_length=1, max_length=4000)


class Create(Note):
    title: str = Field(min_length=1, max_length=180)
    alert_ids: list[UUID] = Field(min_length=1, max_length=100)


class Change(Note):
    revision: int = Field(ge=1)
    status: Literal["new", "investigating", "resolved", "false_positive", "closed"]


def entry(note, status):
    return dict(
        analyst=note.analyst, note=note.note, status=status, timestamp=datetime.now(UTC).isoformat()
    )


def case_router(store):
    router = APIRouter(prefix="/api/cases")
    sessions = store.database.sessions

    @router.get("")
    def cases(synthetic: bool | None = None):
        query = select(CaseRecord)
        if synthetic is not None:
            query = query.where(CaseRecord.synthetic == synthetic)
        with sessions() as db:
            return [row.payload for row in db.scalars(query.order_by(CaseRecord.updated.desc()))]

    @router.post("", status_code=201)
    def create(body: Create):
        ids = [str(x) for x in body.alert_ids]
        with sessions.begin() as db:
            alerts = db.scalars(select(AlertRecord).where(AlertRecord.alert_id.in_(ids))).all()
            if len(alerts) != len(ids) or len({a.synthetic for a in alerts}) != 1:
                raise HTTPException(422, "Choose distinct existing alerts from one evidence mode")
            key = str(uuid4())
            first = entry(body, "new")
            payload = dict(
                case_id=key,
                title=body.title,
                status="new",
                revision=1,
                synthetic=alerts[0].synthetic,
                history=[first],
                alerts=[
                    dict(
                        id=a.alert_id,
                        name=a.payload["name"],
                        host=a.hostname,
                        rule=a.rule_id,
                        severity=a.severity,
                    )
                    for a in alerts
                ],
            )
            db.add(
                CaseRecord(
                    case_id=key,
                    revision=1,
                    synthetic=alerts[0].synthetic,
                    updated=first["timestamp"],
                    payload=payload,
                )
            )
            db.flush()
            db.add_all(CaseAlert(case_id=key, alert_id=a) for a in ids)
            return payload

    @router.patch("/{case_id}")
    def change(case_id: UUID, body: Change):
        key = str(case_id)
        with sessions.begin() as db:
            row = db.get(CaseRecord, key)
            if not row:
                raise HTTPException(404, "Case not found")
            event = entry(body, body.status)
            payload = dict(
                row.payload,
                status=body.status,
                revision=body.revision + 1,
                history=[*row.payload["history"], event],
            )
            result = db.execute(
                update(CaseRecord)
                .where(CaseRecord.case_id == key, CaseRecord.revision == body.revision)
                .values(updated=event["timestamp"], revision=body.revision + 1, payload=payload)
            )
            if result.rowcount != 1:
                raise HTTPException(409, "Case changed. Refresh before saving.")
            return payload

    return router
