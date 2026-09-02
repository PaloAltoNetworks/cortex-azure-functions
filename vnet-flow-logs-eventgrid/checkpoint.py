import hashlib
import itertools
import logging
from datetime import UTC, datetime, timedelta

from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.data.tables import EdmType, EntityProperty, TableServiceClient, TableTransactionError, UpdateMode

# ---------------------------------------------------------------------------
# Module-level singleton — created once at cold start, reused across all
# warm invocations on the same worker instance.
# ---------------------------------------------------------------------------
_checkpoint_manager_instance: 'CheckpointManager | None' = None


def get_checkpoint_manager(
    table_name: str,
    retention_days: int,
    table_url: str | None = None,
    credential=None,
    connection_string: str | None = None,
) -> 'CheckpointManager':
    """
    Return the module-level CheckpointManager singleton, creating it on the
    first call.  Subsequent calls with the same or different arguments return
    the existing instance — configuration is fixed at cold-start time.
    """
    global _checkpoint_manager_instance
    if _checkpoint_manager_instance is None:
        _checkpoint_manager_instance = CheckpointManager(
            table_url=table_url,
            credential=credential,
            connection_string=connection_string,
            table_name=table_name,
            retention_days=retention_days,
        )
    return _checkpoint_manager_instance


class CheckpointManager:
    """
    Manages per-blob processing checkpoints in Azure Table Storage.

    Each checkpoint row tracks how many top-level `records[]` entries have been
    successfully sent for a given blob, so that on the next trigger invocation
    only newly appended records are processed.

    Key scheme (flat table — single partition)
    ------------------------------------------
    PartitionKey : "checkpoints"  (constant — keeps the table flat and readable)
    RowKey       : sha256 hex digest of the full blob_name
                   (blob paths contain '/', '\\', '#', '?' which are forbidden
                   in Table Storage keys, so we hash the full path)
    blob_name    : stored as a plain field so the row is human-readable in the
                   Azure Portal without needing to reverse the hash

    Row fields
    ----------
    processed_record_count : int  — number of top-level records[] already sent
    processed_byte_offset  : Int64 — resume position, just before the closing ']}'
    records_sent_in_slice  : int  — records already sent from the slice at that offset (send failure)
    blob_size_at_last_run  : Int64 — blob.length at last successful run (absent if the host gave None)
    blob_name              : str  — original blob path (for human readability)
    last_updated           : str  — ISO 8601 UTC timestamp of last upsert

    Cleanup
    -------
    `maybe_cleanup_stale()` deletes rows not updated for `retention_days`. A timer function runs it
    (one instance at a time), never `update()`: a cleanup inside a send would block the stream.
    """

    PARTITION_KEY = 'checkpoints'
    DEFAULT_TABLE_NAME = 'vnetflowcheckpoints'

    def __init__(
        self,
        table_url: str | None = None,
        credential=None,
        table_name: str = DEFAULT_TABLE_NAME,
        retention_days: int = 2,
        connection_string: str | None = None,
    ):
        self._table_name = table_name
        self._retention_days = retention_days
        logging.info(f'CheckpointManager initializing: table={table_name}, retention_days={retention_days}')
        if table_url:
            self._client = TableServiceClient(endpoint=table_url, credential=credential)
        else:  # local runs (Azurite)
            self._client = TableServiceClient.from_connection_string(connection_string)
        self._table_client = self._client.get_table_client(table_name)
        self._ensure_table()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get(self, blob_name: str) -> int:
        """
        Return the number of already-processed top-level records for *blob_name*.
        Returns 0 if no checkpoint exists yet.
        """
        row_key = self._make_row_key(blob_name)
        try:
            entity = self._table_client.get_entity(partition_key=self.PARTITION_KEY, row_key=row_key)
            count = int(entity.get('processed_record_count', 0))
            logging.info(f'Checkpoint found for {blob_name}: {count} records already processed')
            return count
        except ResourceNotFoundError:
            logging.info(f'No checkpoint found for {blob_name}, starting from 0')
            return 0

    def get_resume(self, blob_name: str) -> tuple[int, int, int]:
        """Return (processed_byte_offset, records_sent_in_slice, processed_record_count) for *blob_name*.

        No row, a missing field, or a bad value → 0. Reading from 0 may re-send records but never loses data.
        """
        try:
            entity = self._table_client.get_entity(
                partition_key=self.PARTITION_KEY, row_key=self._make_row_key(blob_name)
            )
        except ResourceNotFoundError:
            logging.info(f'No checkpoint found for {blob_name}, starting from byte 0')
            return 0, 0, 0
        # The skip count is kept at offset 0 too: a new file's first send can fail after N records.
        return (
            _non_negative_int(entity, 'processed_byte_offset', blob_name),
            _non_negative_int(entity, 'records_sent_in_slice', blob_name),
            _non_negative_int(entity, 'processed_record_count', blob_name),
        )

    def update(
        self,
        blob_name: str,
        processed_count: int,
        blob_size: int,
        byte_offset: int = 0,
        records_sent_in_slice: int = 0,
    ) -> None:
        """
        Upsert the checkpoint row for *blob_name* with the new *processed_count*,
        resume *byte_offset* and *records_sent_in_slice*. One table write, nothing else.
        """
        # Reject bad values before writing: a bad offset would make the next run skip or re-send bytes.
        # (Real table: -1 was saved, 1.5/True failed with an unclear server error, '5' was accepted.)
        for name, value in (
            ('processed_count', processed_count),
            ('byte_offset', byte_offset),
            ('records_sent_in_slice', records_sent_in_slice),
        ):
            if type(value) is not int or value < 0:  # bool is an int subclass; reject it too
                raise ValueError(f'{name} must be an int >= 0, got {value!r}')
        row_key = self._make_row_key(blob_name)
        now_utc = datetime.now(UTC)
        now_iso = now_utc.strftime('%Y-%m-%dT%H:%M:%S.%f') + 'Z'
        entity = {
            'PartitionKey': self.PARTITION_KEY,
            'RowKey': row_key,
            'blob_name': blob_name,
            'processed_record_count': processed_count,
            # Int64: the SDK rejects a plain int above 2**31 - 1 (TypeError), and flow-log files can be multi-GB.
            'processed_byte_offset': EntityProperty(byte_offset, EdmType.INT64),
            'records_sent_in_slice': records_sent_in_slice,
            'blob_size_at_last_run': None if blob_size is None else EntityProperty(blob_size, EdmType.INT64),
            'last_updated': now_iso,
        }
        self._table_client.upsert_entity(entity=entity, mode=UpdateMode.REPLACE)
        logging.info(
            f'Checkpoint updated for {blob_name}: processed_record_count={processed_count}, '
            f'byte_offset={byte_offset}, records_sent_in_slice={records_sent_in_slice}, '
            f'blob_size={blob_size} bytes, last_updated={now_iso}'
        )

    def maybe_cleanup_stale(self, retention_days: int | None = None) -> int:
        """
        Delete checkpoint rows whose *last_updated* is older than *retention_days*.
        Returns the number of rows deleted.

        Streams only the keys (`select`) page by page, and deletes each 100 rows (the Table batch limit, one
        partition) as soon as they are read, so memory stays at one batch whatever the table size.
        ISO 8601 'Z' timestamps sort as strings, so the server-side `lt` filter is a time comparison.
        A batch with a row that is already gone fails as a whole (TableTransactionError); it is logged and the
        next run deletes what is left.
        """
        days = self._retention_days if retention_days is None else retention_days
        cutoff_iso = (datetime.now(UTC) - timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%S.%f') + 'Z'
        logging.info(f'Running stale checkpoint cleanup: deleting rows with last_updated < {cutoff_iso}')

        # query_entities, not list_entities: list_entities(filter=...) silently ignores the filter and
        # returns every row, which would delete fresh checkpoints too.
        rows = self._table_client.query_entities(
            f"last_updated lt '{cutoff_iso}'", select=['PartitionKey', 'RowKey'], results_per_page=100
        )
        deleted = 0
        for chunk in _chunks(rows, 100):
            try:
                self._table_client.submit_transaction([('delete', row, {}) for row in chunk])
                deleted += len(chunk)
            except TableTransactionError as e:
                logging.warning(f'Stale checkpoint batch of {len(chunk)} not deleted (next run retries): {e}')
        logging.info(f'Stale checkpoint cleanup complete: {deleted} row(s) deleted')
        return deleted

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _make_row_key(self, blob_name: str) -> str:
        """
        Derive a stable, Table-Storage-safe RowKey from the full *blob_name*.

        blob_name example:
            insights-logs-flowlogflowevent/resourceId=.../y=2024/m=01/d=15/h=10/m=00/PT1H.json

        Azure Table Storage forbids '/', '\\', '#', '?' in key fields, all of
        which appear in blob paths.  We use the SHA-256 hex digest of the full
        path as the RowKey.  The original path is stored in the `blob_name`
        field of the row for human readability in the Azure Portal.

        A single constant PartitionKey ("checkpoints") keeps the table flat and
        allows all rows to be batch-deleted in a single transaction per chunk.
        """
        return hashlib.sha256(blob_name.encode('utf-8')).hexdigest()

    def _ensure_table(self) -> None:
        """Create the checkpoint table if it does not already exist."""
        try:
            self._client.create_table(self._table_name)
            logging.info(f'Created checkpoint table: {self._table_name}')
        except ResourceExistsError:
            pass  # Table already exists — expected on all runs after the first


# ------------------------------------------------------------------
# Module-level helpers
# ------------------------------------------------------------------


def _non_negative_int(entity: dict, field: str, blob_name: str) -> int:
    """Read *field* as an int >= 0. Missing → 0. Bad value → 0 with a warning. Unwraps Int64 EntityProperty."""
    if field not in entity:
        return 0
    value = entity[field]
    value = getattr(value, 'value', value)  # Int64 fields come back as EntityProperty
    if type(value) is int and value >= 0:  # bool is an int subclass; reject it too
        return value
    logging.warning(f'Checkpoint for {blob_name}: invalid {field} {value!r}, using 0')
    return 0


def _chunks(items, size: int):
    """Yield lists of up to *size* items from any iterable, without reading it all first."""
    it = iter(items)
    while chunk := list(itertools.islice(it, size)):
        yield chunk
