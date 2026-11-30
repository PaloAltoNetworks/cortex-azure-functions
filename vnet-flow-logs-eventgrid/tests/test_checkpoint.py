"""Tests for the byte-offset checkpoint."""

import logging

import pytest
from azure.core.exceptions import ResourceNotFoundError
from azure.data.tables import EdmType, EntityProperty, TableTransactionError
from checkpoint import CheckpointManager

BLOB = 'insights-logs-flowlogflowevent/flowLogResourceID=/X/y=2026/m=11/d=08/h=10/m=00/PT1H.json'
FIVE_GIB = 5 * 1024**3
INT32_MAX = 2**31 - 1


class _FakeTable:
    """Behaves like the real azure-data-tables 12.7 client against a real table:
    a plain int above INT32 cannot be written (TypeError), INT64 values come back as EntityProperty, and
    list_entities() silently ignores filter= (returns every row) while query_entities() applies it."""

    def __init__(self, row=None, fail_batches=()):
        self.row = row
        self.deleted = []
        self.batches = 0
        self.fail_batches = fail_batches  # batch numbers (1-based) that fail like a real 404 inside a batch

    def list_entities(self, **kwargs):
        return [dict(self.row)] if self.row else []

    def query_entities(self, query_filter, **kwargs):
        cutoff = query_filter.split("'")[1]  # "last_updated lt '<iso>'"
        return [dict(self.row)] if self.row and self.row['last_updated'] < cutoff else []

    def submit_transaction(self, operations):
        # Real table: one missing row → TableTransactionError (not ResourceNotFoundError),
        # and Azure rolls back the whole batch.
        self.batches += 1
        if self.batches in self.fail_batches:
            raise TableTransactionError(message='1:The specified resource does not exist.')
        self.deleted += [entity['RowKey'] for _, entity, _ in operations]

    def upsert_entity(self, entity, mode):
        for v in entity.values():
            if type(v) is int and not -(2**31) <= v <= INT32_MAX:
                raise TypeError(f'{v} is too large to be cast to type EdmType.INT32.')
        self.row = dict(entity)

    def get_entity(self, partition_key, row_key):
        if self.row is None or self.row.get('RowKey', row_key) != row_key:
            raise ResourceNotFoundError()
        return dict(self.row)


def _manager(table):
    mgr = CheckpointManager.__new__(CheckpointManager)
    mgr._table_client = table
    mgr._retention_days = 2
    return mgr


def test_offset_and_skip_count_round_trip():
    mgr = _manager(_FakeTable())
    mgr.update(BLOB, 30, 5000, byte_offset=4998, records_sent_in_slice=2)
    assert mgr.get_resume(BLOB) == (4998, 2, 30)


def test_missing_row_resumes_from_zero():
    assert _manager(_FakeTable()).get_resume(BLOB) == (0, 0, 0)


def test_skip_count_kept_when_first_read_of_a_file_failed():
    # First run of a new file (offset 0) sent 3 records, then the send failed. Next run must skip those 3.
    mgr = _manager(_FakeTable())
    mgr.update(BLOB, 0, 1000, byte_offset=0, records_sent_in_slice=3)
    assert mgr.get_resume(BLOB) == (0, 3, 0)


def test_row_without_offset_fields_resumes_from_byte_zero():
    # An older row (record count only, no offset) must not make us skip bytes.
    mgr = _manager(_FakeTable({'processed_record_count': 5}))
    assert mgr.get_resume(BLOB) == (0, 0, 5)


def test_update_without_new_args_saves_zero_offset_and_skip():
    table = _FakeTable()
    _manager(table).update(BLOB, 7, 100)
    assert _manager(table).get_resume(BLOB) == (0, 0, 7)


def test_offset_above_2gib_round_trips():
    # PT1H.json files can be several GB. A plain int > INT32 cannot even be written.
    table = _FakeTable()
    mgr = _manager(table)
    mgr.update(BLOB, 1_000_000, FIVE_GIB + 2, byte_offset=FIVE_GIB, records_sent_in_slice=0)
    assert mgr.get_resume(BLOB) == (FIVE_GIB, 0, 1_000_000)
    assert table.row['processed_byte_offset'] == EntityProperty(FIVE_GIB, EdmType.INT64)
    assert table.row['blob_size_at_last_run'] == EntityProperty(FIVE_GIB + 2, EdmType.INT64)


def test_resume_values_are_plain_ints():
    mgr = _manager(_FakeTable())
    mgr.update(BLOB, 3, 10, byte_offset=8, records_sent_in_slice=1)
    assert all(type(v) is int for v in mgr.get_resume(BLOB))


def test_small_blob_size_is_stored_as_int64_too():
    table = _FakeTable()
    _manager(table).update(BLOB, 1, 5000, byte_offset=10)
    assert table.row['blob_size_at_last_run'] == EntityProperty(5000, EdmType.INT64)


def test_unknown_blob_size_is_accepted():
    # The host can report blob.length = None; the old code stored it, so must we.
    table = _FakeTable()
    _manager(table).update(BLOB, 1, None, byte_offset=10)
    assert table.row['blob_size_at_last_run'] is None
    assert _manager(table).get_resume(BLOB) == (10, 0, 1)


@pytest.mark.parametrize('field', ['processed_count', 'byte_offset', 'records_sent_in_slice'])
@pytest.mark.parametrize('bad', [-1, 1.5, True, '5', None])
def test_update_rejects_bad_values_and_writes_nothing(field, bad):
    # Real table: -1 was saved, 1.5/True failed with an unclear server error, '5' was accepted.
    table = _FakeTable()
    args = {'processed_count': 1, 'byte_offset': 10, 'records_sent_in_slice': 0, field: bad}
    with pytest.raises(ValueError, match=field):
        _manager(table).update(BLOB, args['processed_count'], 100, args['byte_offset'], args['records_sent_in_slice'])
    assert table.row is None


@pytest.mark.parametrize('bad', ['abc', -1, None, 1.5, True])
def test_bad_stored_offset_resumes_from_zero_with_warning(bad, caplog):
    # Reading from 0 may re-send records (duplicates) but never loses data.
    mgr = _manager(
        _FakeTable({'processed_byte_offset': bad, 'records_sent_in_slice': bad, 'processed_record_count': 4})
    )
    with caplog.at_level(logging.WARNING):
        assert mgr.get_resume(BLOB) == (0, 0, 4)
    assert 'processed_byte_offset' in caplog.text


def test_get_resume_uses_the_same_row_key_as_before():
    table = _FakeTable()
    mgr = _manager(table)
    mgr.update(BLOB, 1, 10, byte_offset=8)
    assert table.row['RowKey'] == mgr._make_row_key(BLOB)
    assert mgr.get_resume('other/PT1H.json') == (0, 0, 0)


def test_cleanup_keeps_a_fresh_row():
    # list_entities(filter=...) ignores the filter, so a cleanup built on it deletes every checkpoint
    # (fresh ones too) on each cold start → every open file re-read from byte 0.
    table = _FakeTable()
    mgr = _manager(table)
    mgr.update(BLOB, 1, 10, byte_offset=8)
    mgr.maybe_cleanup_stale(retention_days=2)
    assert table.deleted == []
    assert mgr.get_resume(BLOB) == (8, 0, 1)


def test_cleanup_deletes_a_stale_row():
    table = _FakeTable()
    mgr = _manager(table)
    mgr.update(BLOB, 1, 10, byte_offset=8)
    table.row['last_updated'] = '2020-01-01T00:00:00.000000Z'
    mgr.maybe_cleanup_stale(retention_days=2)
    assert table.deleted == [mgr._make_row_key(BLOB)]


def _stale_rows(n):
    return [
        {'PartitionKey': 'checkpoints', 'RowKey': f'r{i}', 'last_updated': '2020-01-01T00:00:00.000000Z'}
        for i in range(n)
    ]


def test_failed_cleanup_batch_does_not_stop_the_next_batch(caplog):
    # A concurrent worker deleted a row → batch 1 fails as a whole. Batch 2 must still run, and nothing raises.
    table = _FakeTable(fail_batches={1})
    table.query_entities = lambda query_filter, **kw: _stale_rows(150)
    with caplog.at_level(logging.INFO):
        _manager(table).maybe_cleanup_stale(retention_days=2)
    assert table.batches == 2
    assert table.deleted == [f'r{i}' for i in range(100, 150)]
    assert '50 row(s) deleted' in caplog.text  # the failed chunk is not counted


def test_cleanup_streams_keys_only_and_deletes_each_batch_as_it_reads():
    """Review: list() loaded every stale row with every field. Now one batch of keys is in memory at a time."""
    table = _FakeTable()
    pulled, calls = [], []

    def rows():
        for row in _stale_rows(250):
            pulled.append(row)
            yield row

    def query(query_filter, **kw):
        calls.append(kw)
        return rows()

    def submit(operations):
        assert len(pulled) <= table.batches * 100 + 100  # never more than one batch ahead
        table.batches += 1
        table.deleted += [e['RowKey'] for _, e, _ in operations]

    table.query_entities, table.submit_transaction = query, submit
    assert _manager(table).maybe_cleanup_stale() == 250
    assert calls[0]['select'] == ['PartitionKey', 'RowKey']
    assert table.batches == 3 and len(table.deleted) == 250


def test_get_still_returns_record_count():
    # get() still returns the record count, for callers that only need the count.
    mgr = _manager(_FakeTable())
    mgr.update(BLOB, 12, 100, byte_offset=98)
    assert mgr.get(BLOB) == 12
