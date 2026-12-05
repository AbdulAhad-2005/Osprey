import json
from datetime import UTC, datetime
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select

from osprey.db.session import SessionLocal
from osprey.main import app
from osprey.models import EngagementRow, ObservationOccurrenceRow, ObservationRow


def test_bundle_import_restores_timestamps_and_links_in_any_table_order():
    token = uuid4().hex
    engagement_id = token[:16]
    observation_id = token[:12]
    target = f"{token[:15]}7.invalid"
    with SessionLocal.begin() as db:
        db.add(EngagementRow(id=engagement_id, target=target))
        db.add(ObservationRow(id=observation_id, engagement_id=engagement_id, type="fixture"))
        db.flush()
        db.add(ObservationOccurrenceRow(engagement_id=engagement_id, observation_id=observation_id))

    with TestClient(app) as client:
        export = client.get(f"/api/v1/engagements/{engagement_id}/export")
        assert export.status_code == 200
        bundle = export.json()
        bundle["tables"]["observation_occurrences"][0]["created_at"] = "2026-12-01T17:45:00+05:00"

        # JSON callers can reorder object keys, including putting child tables first.
        imported = client.post(
            "/api/v1/engagements/import",
            content=json.dumps(bundle, sort_keys=True),
            headers={"Content-Type": "application/json"},
        )
        assert imported.status_code == 200
        imported_id = imported.json()["id"]
        assert imported_id != engagement_id

        repeated = client.post("/api/v1/engagements/import", json=bundle)
        assert repeated.status_code == 200
        assert repeated.json()["id"] not in {engagement_id, imported_id}

        bundle["tables"]["observation_occurrences"][0]["created_at"] = "invalid date"
        invalid = client.post("/api/v1/engagements/import", json=bundle)
        assert invalid.status_code == 400
        assert "observation_occurrences.created_at" in invalid.json()["detail"]

    with SessionLocal() as db:
        occurrence = db.scalars(
            select(ObservationOccurrenceRow).filter_by(engagement_id=imported_id)
        ).one()
        created_at = occurrence.created_at
        if created_at.tzinfo is None:  # SQLite discards the UTC offset when reading.
            created_at = created_at.replace(tzinfo=UTC)
        assert created_at == datetime(2026, 12, 1, 12, 45, tzinfo=UTC)
        assert occurrence.observation_id != observation_id
        assert db.get(ObservationRow, occurrence.observation_id).engagement_id == imported_id
        assert len(db.scalars(select(EngagementRow).filter_by(target=target)).all()) == 3
