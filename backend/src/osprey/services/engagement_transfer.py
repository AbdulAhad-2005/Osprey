"""Export/import one engagement's full data as a portable JSON bundle.

Generic over the schema (reflects Base.metadata) instead of a hand-maintained
table list, so a new table with an engagement_id column is covered
automatically. Scope: single-engagement transfer between two installs (e.g.
sharing a finished engagement with someone else) — not a full-database backup.

Import always mints a fresh engagement id (never reuses the exported one,
which could collide with an existing local engagement for the same target)
and rewrites engagement_id on every row to match. The few autoincrement
integer-PK tables (chat_events, conversation_messages, finding_occurrences,
asset_edges, observation_occurrences, recovery_observations,
surface_expansion, tool_coverage) drop their original id so the target DB
assigns its own — nothing else references those ids, so no further remapping
is needed (verified against the schema's actual FKs). Content-addressed
varchar ids (findings/observations/...) are regenerated to avoid collisions.
"""

from __future__ import annotations

import datetime
import secrets
from typing import Any

from sqlalchemy import Date, DateTime, Table, insert, select
from sqlalchemy.orm import Session

from osprey.db.base import Base
from osprey.db.session import SessionLocal
from osprey.models.engagement import EngagementRow
from osprey.services.engagement_store import _next_engagement_id, _slugify_target

BUNDLE_VERSION = 1

_AUTOINCREMENT_TABLES = frozenset({
    "chat_events", "conversation_messages", "finding_occurrences",
    "asset_edges", "observation_occurrences", "recovery_observations",
    "surface_expansion", "tool_coverage",
})

# Tables whose own id is a content-derived string, not scoped by
# engagement_id — collides across two exports of overlapping data (confirmed
# live: re-importing an engagement back into its own database hit a
# duplicate-key error on audit_entries, since its id is the same hash
# regardless of which engagement it's attached to). Get a fresh random id on
# import instead. The two FKs that point at these (finding_occurrences ->
# findings, observation_occurrences -> observations) are rewritten to match.
# Known gap: a soft reference to one of these ids embedded inside another
# row's own JSON column (rather than a real FK) isn't rewritten — out of
# scope for this first version.
_REGENERATE_ID_TABLES = frozenset({
    "attack_paths", "audit_entries", "evidence", "exploit_candidates",
    "findings", "observations", "questions", "hypotheses", "runs", "scan_runs",
    "suppressed_promotions",
})
_FK_REMAP = {  # (table, fk_column) -> id-source table
    ("finding_occurrences", "finding_id"): "findings",
    ("observation_occurrences", "observation_id"): "observations",
}


def _engagement_tables() -> dict[str, Table]:
    return {
        table.name: table
        for table in Base.metadata.sorted_tables
        if table.name != "engagements" and "engagement_id" in table.columns
    }


def _to_jsonable(value: Any) -> Any:
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    return value


def _restore_temporal_columns(table: Table, row: dict[str, Any]) -> None:
    for column in table.columns:
        value = row.get(column.name)
        if not isinstance(value, str):
            continue
        try:
            if isinstance(column.type, DateTime):
                timestamp = datetime.datetime.fromisoformat(value)
                if column.type.timezone:
                    # SQLite exports these columns as naive UTC and drops offsets on insert.
                    if timestamp.tzinfo is None:
                        timestamp = timestamp.replace(tzinfo=datetime.UTC)
                    timestamp = timestamp.astimezone(datetime.UTC)
                row[column.name] = timestamp
            elif isinstance(column.type, Date):
                row[column.name] = datetime.date.fromisoformat(value)
        except (ValueError, OverflowError) as exc:
            raise ValueError(f"Invalid ISO date or timestamp for {table.name}.{column.name}") from exc


def export_engagement(engagement_id: str) -> dict[str, Any] | None:
    """Everything recorded for one engagement, keyed by table name."""
    db: Session = SessionLocal()
    try:
        eng_row = db.get(EngagementRow, engagement_id)
        if eng_row is None:
            return None
        engagement = {c.name: _to_jsonable(getattr(eng_row, c.name)) for c in EngagementRow.__table__.columns}

        tables: dict[str, list[dict[str, Any]]] = {}
        for name, table in _engagement_tables().items():
            result = db.execute(select(table).where(table.c.engagement_id == engagement_id))
            rows = [{key: _to_jsonable(value) for key, value in row.items()} for row in result.mappings()]
            if rows:
                tables[name] = rows

        return {
            "bundle_version": BUNDLE_VERSION,
            "engagement": engagement,
            "tables": tables,
        }
    finally:
        db.close()


def import_engagement(bundle: dict[str, Any]) -> str:
    """Insert a bundle under a freshly-minted engagement id. Returns that id."""
    if bundle.get("bundle_version") != BUNDLE_VERSION:
        raise ValueError(f"Unsupported bundle_version: {bundle.get('bundle_version')!r}")
    source = dict(bundle.get("engagement") or {})
    if not source.get("id") or not source.get("target"):
        raise ValueError("Bundle is missing engagement id/target")

    db: Session = SessionLocal()
    try:
        slug = _slugify_target(str(source["target"]))
        new_id = _next_engagement_id(db, slug)
        source["id"] = new_id
        source.pop("created_at", None)  # let the DB default stamp import time
        source.pop("updated_at", None)
        db.execute(insert(EngagementRow.__table__).values(**source))

        tables = _engagement_tables()
        bundle_tables = bundle.get("tables") or {}

        # Pass 1: mint a fresh id for every row in a _REGENERATE_ID_TABLES
        # table, before any insert — _FK_REMAP needs the full map built first.
        id_maps: dict[str, dict[str, str]] = {}
        for name in _REGENERATE_ID_TABLES:
            rows = bundle_tables.get(name) or []
            id_maps[name] = {
                row["id"]: secrets.token_hex(max(4, len(str(row["id"])) // 2))[: len(str(row["id"]))]
                for row in rows if row.get("id")
            }

        for name, table in tables.items():
            rows = bundle_tables.get(name)
            if not rows:
                continue
            payload = []
            for row in rows:
                row = dict(row)
                _restore_temporal_columns(table, row)
                row["engagement_id"] = new_id
                if name in _AUTOINCREMENT_TABLES:
                    row.pop("id", None)
                elif name in _REGENERATE_ID_TABLES and row.get("id") in id_maps[name]:
                    row["id"] = id_maps[name][row["id"]]
                for (fk_table, fk_col), src_table in _FK_REMAP.items():
                    if name == fk_table and row.get(fk_col) in id_maps.get(src_table, {}):
                        row[fk_col] = id_maps[src_table][row[fk_col]]
                payload.append(row)
            db.execute(insert(table), payload)

        db.commit()
        return new_id
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
