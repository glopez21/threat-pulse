"""
TimescaleDB schema preparation for the SIEM store.

The deployed ``log_entries`` table grows ~3.2M rows/day as a plain Postgres
table with no chunking, compression or retention. This module converts it into
a proper TimescaleDB hypertable (idempotently) and installs compression +
retention policies so storage stays bounded and hot queries stay fast.

This runs automatically at service startup:

1. If ``log_entries`` is not yet a hypertable:
   - drop the legacy child FK (``alerts.log_entry_id`` -> ``log_entries.id``)
   - drop the ``log_entries`` primary key (hypertables cannot have a unique
     index that omits the partition column)
   - promote the table to a hypertable partitioned on ``timestamp``
     (migrating existing rows into chunks)
   - recreate a plain (non-unique) index on ``id`` so point lookups stay fast
2. Enable compression (segment by ``level``/``source_name``, order by
   ``timestamp desc``) and add compression + retention policies.

All steps are guarded so repeated startups are no-ops against a store that is
already a hypertable.
"""

import logging

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

logger = logging.getLogger(__name__)

HYPERTABLE_NAME = "log_entries"
PARTITION_COLUMN = "timestamp"
CHUNK_INTERVAL = "1 day"
COMPRESS_AFTER = "2 days"


async def _is_hypertable(engine: AsyncEngine) -> bool:
    async with engine.connect() as conn:
        row = await conn.execute(
            text(
                "SELECT 1 FROM timescaledb_information.hypertables "
                "WHERE hypertable_name = :name"
            ),
            {"name": HYPERTABLE_NAME},
        )
        return row.first() is not None


async def _promote_to_hypertable(engine: AsyncEngine, retry_days: int) -> None:
    if await _is_hypertable(engine):
        logger.info("log_entries is already a hypertable; skipping promotion")
        return

    logger.info("Promoting log_entries to a TimescaleDB hypertable (one-time migration)")
    async with engine.begin() as conn:
        await conn.execute(text("SET LOCAL lock_timeout = '15s'"))
        # Remove the FK from the (empty) alerts table so the log_entries
        # PK can be dropped without constraint conflicts.
        await conn.execute(
            text(
                "ALTER TABLE alerts "
                "DROP CONSTRAINT IF EXISTS alerts_log_entry_id_fkey"
            )
        )
        await conn.execute(
            text(
                "ALTER TABLE log_entries "
                "DROP CONSTRAINT IF EXISTS log_entries_pkey"
            )
        )
        await conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_log_entries_id "
                "ON log_entries (id)"
            )
        )
        # create_hypertable(migrate_data => TRUE) copies the existing 13GB+
        # of rows into time chunks. Convert-only wording: the two-arg form
        # (relation, partition column) keeps the default 7-day chunk interval.
        await conn.execute(
            text(
                "SELECT create_hypertable("
                "  'log_entries', 'timestamp',"
                "  chunk_time_interval => INTERVAL '1 day',"
                "  if_not_exists => TRUE,"
                "  migrate_data => TRUE"
                ")"
            )
        )
    logger.info("log_entries is now a hypertable with 1-day chunks")


async def _enable_compression(engine: AsyncEngine) -> None:
    if not await _is_hypertable(engine):
        logger.warning("log_entries is not a hypertable; skipping compression setup")
        return

    async with engine.begin() as conn:
        await conn.execute(text("SET LOCAL lock_timeout = '15s'"))
        await conn.execute(
            text(
                "ALTER TABLE log_entries SET ("
                "  timescaledb.compress,"
                "  timescaledb.compress_segmentby = 'level, source_name',"
                "  timescaledb.compress_orderby = 'timestamp DESC'"
                ")"
            )
        )
        await conn.execute(
            text(
                "SELECT add_compression_policy('log_entries', "
                "INTERVAL '2 days', if_not_exists => TRUE)"
            )
        )
    logger.info("Compression enabled on log_entries (chunks older than 2 days)")


async def _add_retention(engine: AsyncEngine, retention_days: int) -> None:
    if not await _is_hypertable(engine):
        logger.warning("log_entries is not a hypertable; skipping retention setup")
        return

    async with engine.begin() as conn:
        await conn.execute(text("SET LOCAL lock_timeout = '15s'"))
        await conn.execute(
            text(
                "SELECT add_retention_policy('log_entries', "
                "drop_after => make_interval(days => :days), "
                "if_not_exists => TRUE)"
            ),
            {"days": int(retention_days)},
        )
    logger.info(
        "Retention policy set on log_entries: dropping chunks older than %s days",
        retention_days,
    )


async def prepare_timescale(engine: AsyncEngine, retention_days: int = 90) -> None:
    """
    Idempotently convert the SIEM log store into a managed hypertable.

    Safe to call on every startup; all steps are guarded no-ops once applied.
    """
    try:
        await _promote_to_hypertable(engine, retention_days)
        await _enable_compression(engine)
        await _add_retention(engine, retention_days)
    except Exception as e:
        # Never let the API fail to start because schema prep had a hiccup;
        # report loudly and continue serving (retry on next restart).
        logger.error("Timescale preparation failed: %s", e, exc_info=True)
