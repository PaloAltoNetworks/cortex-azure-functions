"""Tests for blob_reader (parse_event, open_blob_stream)."""

import copy
import json
import logging
from pathlib import Path
from unittest.mock import patch

import ijson
import pytest
from blob_reader import RECORDS_PREFIX, env_number, open_blob_stream, parse_event

DATA = Path(__file__).parent / 'data'

# Checkpoint key the old blob trigger used for this file (blob.name): container prefix,
# raw '=' and '/', upper case. Must match exactly, because checkpoint.py hashes it.
EVENT_1_KEY = (
    'insights-logs-flowlogflowevent/flowLogResourceID=/00000000-0000-0000-0000-000000000000_NETWORKWATCHERRG/'
    'NETWORKWATCHER_EASTUS_EXAMPLEVNETNAME0001-VIRTUAL-NETWORK-RG-FLOWLOG-TEST-EXAM-FLOWLOG/'
    'y=2026/m=11/d=04/h=11/m=00/macAddress=000D3A000001/PT1H.json'
)


def _event(n=1):
    return json.loads((DATA / f'event_{n}.json').read_text())[0]


class TestParseEvent:
    def test_valid_event_returns_name_url_and_length(self):
        ev = _event(1)
        result = parse_event(ev)
        assert result.blob_name == EVENT_1_KEY
        assert result.blob_url == ev['data']['url']
        assert result.content_length == 114519

    @pytest.mark.parametrize('n', [1, 2, 3])
    def test_all_real_fixtures_parse(self, n):
        ev = _event(n)
        result = parse_event(ev)
        assert result is not None
        assert result.blob_name.startswith('insights-logs-flowlogflowevent/')
        assert result.blob_name.endswith('/PT1H.json')
        assert result.content_length == ev['data']['contentLength']

    def test_wrong_event_type_returns_none_and_warns(self, caplog):
        ev = _event(1)
        ev['eventType'] = 'Microsoft.Storage.BlobDeleted'
        with caplog.at_level(logging.WARNING):
            assert parse_event(ev) is None
        assert 'Microsoft.Storage.BlobDeleted' in caplog.text

    @pytest.mark.parametrize('field', ['url', 'contentLength'])
    def test_missing_field_returns_none_and_warns(self, field, caplog):
        ev = _event(1)
        del ev['data'][field]
        with caplog.at_level(logging.WARNING):
            assert parse_event(ev) is None
        assert field in caplog.text

    @pytest.mark.parametrize('bad', [None, 'not-a-dict', {}, {'eventType': 'Microsoft.Storage.BlobCreated'}])
    def test_malformed_event_returns_none(self, bad):
        assert parse_event(bad) is None

    @pytest.mark.parametrize('length', [-1, '114519', 1.5, True, None])
    def test_invalid_content_length_returns_none(self, length):
        ev = _event(1)
        ev['data']['contentLength'] = length
        assert parse_event(ev) is None

    def test_url_encoded_path_is_decoded(self):
        ev = _event(1)
        ev['data']['url'] = ev['data']['url'].replace('=', '%3D')
        assert parse_event(ev).blob_name == EVENT_1_KEY

    def test_url_is_returned_unchanged(self):
        ev = _event(1)
        ev['data']['url'] = ev['data']['url'].replace('=', '%3D')
        assert parse_event(ev).blob_url == ev['data']['url']

    def test_works_on_any_azure_cloud(self):
        ev = _event(1)
        ev['data']['url'] = ev['data']['url'].replace('blob.core.windows.net', 'blob.core.usgovcloudapi.net')
        assert parse_event(ev).blob_name == EVENT_1_KEY

    def test_zero_length_is_returned_for_caller_to_skip(self):
        ev = _event(1)
        ev['data']['contentLength'] = 0
        result = parse_event(ev)
        assert result.content_length == 0
        assert result.blob_name == EVENT_1_KEY

    def test_url_without_blob_path_returns_none(self):
        ev = _event(1)
        ev['data']['url'] = 'https://acct.blob.core.windows.net/'
        assert parse_event(ev) is None

    @pytest.mark.parametrize(
        'url',
        [
            'not a url',
            '/insights-logs-flowlogflowevent/x/PT1H.json',  # no scheme or host
            'http://acct.blob.core.windows.net/insights-logs-flowlogflowevent/x/PT1H.json',  # not https
            'https://acct.blob.core.windows.net/insights-logs-flowlogflowevent',  # container only
            'https://acct.blob.core.windows.net/insights-logs-flowlogflowevent/',  # container, empty blob
            'https:///insights-logs-flowlogflowevent/x/PT1H.json',  # empty host
        ],
    )
    def test_non_blob_url_returns_none_and_warns(self, url, caplog):
        ev = _event(1)
        ev['data']['url'] = url
        with caplog.at_level(logging.WARNING):
            assert parse_event(ev) is None
        assert 'data.url' in caplog.text

    def test_query_string_is_not_part_of_blob_name(self):
        ev = _event(1)
        ev['data']['url'] += '?sv=1&sig=secret'
        assert parse_event(ev).blob_name == EVENT_1_KEY

    def test_does_not_modify_input(self):
        ev = _event(1)
        before = copy.deepcopy(ev)
        parse_event(ev)
        assert ev == before


class _FakeDownloader:
    """Stands in for StorageStreamDownloader. Only chunks() exists, so readall()/content_as_bytes() would fail."""

    def __init__(self, chunks):
        self._chunks = chunks
        self.pulled = 0
        # Like the SDK: bytes from the offset to the end. Unknown for generator chunks (error tests only).
        self.size = sum(map(len, chunks)) if isinstance(chunks, list) else 0

    def chunks(self):
        for c in self._chunks:
            self.pulled += 1
            yield c


class TestOpenBlobStream:
    URL = 'https://acct.blob.core.windows.net/insights-logs-flowlogflowevent/x/PT1H.json'

    def _open(self, chunks, offset=0, credential='cred'):
        downloader = _FakeDownloader(chunks)
        with patch('blob_reader.BlobClient') as blob_client:
            blob_client.from_blob_url.return_value.download_blob.return_value = downloader
            stream = open_blob_stream(self.URL, credential, offset=offset)
        return stream, blob_client, downloader

    def test_uses_url_credential_shared_transport_and_small_chunks(self):
        import blob_reader

        _, blob_client, _ = self._open([b'{}'], credential='my-cred')
        blob_client.from_blob_url.assert_called_once_with(
            self.URL,
            credential='my-cred',
            transport=blob_reader._TRANSPORT,
            max_single_get_size=4 * 1024 * 1024,
            max_chunk_get_size=1024 * 1024,
        )

    def test_offset_zero_returns_raw_bytes_without_framing(self):
        stream, blob_client, _ = self._open([b'{"records":', b'[1,2]}'])
        assert stream.read(1000) + stream.read(1000) == b'{"records":[1,2]}'
        blob_client.from_blob_url.return_value.download_blob.assert_called_once_with(offset=None)

    def test_offset_reads_range_from_offset(self):
        _, blob_client, _ = self._open([b']}'], offset=500)
        blob_client.from_blob_url.return_value.download_blob.assert_called_once_with(offset=500)

    def test_offset_slice_becomes_valid_json(self):
        # Slice after a saved offset starts with ',' -> prefix added, comma dropped.
        stream, _, _ = self._open([b',{"a":1},{"a":2}]}'], offset=500)
        assert stream.read(1000) + stream.read(1000) == b'{"records":[{"a":1},{"a":2}]}'
        assert RECORDS_PREFIX == b'{"records":['

    @pytest.mark.parametrize('chunk_size', [1, 7, 4096, 10**9])
    def test_resume_on_real_snapshots_gives_only_new_records(self, chunk_size):
        # snapshot1 (28 records) is snapshot2 (30 records) minus its tail; offset = len(snapshot1) - 2.
        old = (DATA / 'pt1h_snapshot1.json').read_bytes()
        new = (DATA / 'pt1h_snapshot2.json').read_bytes()
        offset = len(old) - 2
        tail = new[offset:]
        chunks = [tail[i : i + chunk_size] for i in range(0, len(tail), chunk_size)]
        stream, _, _ = self._open(chunks, offset=offset)
        records = list(ijson.items(stream, 'records.item'))
        assert records == json.loads(new)['records'][28:]
        assert len(records) == 2

    def test_comma_after_empty_first_chunk_is_dropped(self):
        stream, _, _ = self._open([b'', b',', b'{"a":1}]}'], offset=5)
        assert list(ijson.items(stream, 'records.item')) == [{'a': 1}]

    @pytest.mark.parametrize('first', [b'{"a":1}]}', b'"a":1}]}', b' ,{"a":1}]}', b'x'])
    def test_slice_not_starting_with_comma_or_bracket_raises(self, first):
        # A wrong offset (e.g. just after a mid-file comma) would parse as valid JSON and re-send old
        # records. Cortex does not deduplicate, so this must fail loudly instead.
        stream, _, _ = self._open([b'', first], offset=5)
        with pytest.raises(ValueError, match='offset 5'):
            stream.read(100)

    def test_wrong_offset_on_real_snapshot_raises(self):
        new = (DATA / 'pt1h_snapshot2.json').read_bytes()
        offset = new.index(b'},{', len(new) // 2) + 2  # right after a comma between two old records
        stream, _, _ = self._open([new[offset:]], offset=offset)
        with pytest.raises(ValueError):
            list(ijson.items(stream, 'records.item'))

    @pytest.mark.parametrize('chunks', [[], [b''], [b'', b'']])
    def test_empty_slice_at_offset_raises_clear_error(self, chunks):
        # Caller asked for bytes at/after EOF. That is a caller bug (it must skip or reset), not "0 records".
        stream, _, _ = self._open(chunks, offset=5)
        with pytest.raises(ValueError, match='empty'):
            stream.read(100)

    @pytest.mark.parametrize('offset', [0, 5])
    def test_error_mid_download_reaches_caller(self, offset):
        # SDK pins later chunks to the first etag; an append mid-read gives HTTP 412 (ResourceModifiedError).
        # It must surface so the caller retries without moving the offset — never look like a clean end of file.
        class ResourceModifiedError(Exception):
            pass

        def chunks():
            yield b',{"a":1}'
            raise ResourceModifiedError('412')

        stream, _, _ = self._open(chunks(), offset=offset)
        with pytest.raises(ResourceModifiedError):
            stream.readall()

    @pytest.mark.parametrize('offset', [0, 5])
    def test_close_stops_the_download(self, offset):
        # The real SDK iterator has no close(); it fetches only on next(). So "closed" = never pulled again.
        stream, _, downloader = self._open([b',bc', b'def', b'ghi'], offset=offset)
        stream.read(2)
        pulled = downloader.pulled
        stream.close()
        assert stream.closed
        with pytest.raises(ValueError):  # io: read of closed file
            stream.read(1)
        assert downloader.pulled == pulled

    def test_context_manager_closes_the_stream(self):
        stream, _, downloader = self._open([b'abc', b'def'])
        with stream:
            stream.read(1)
        assert stream.closed
        assert downloader.pulled == 1

    def test_duplicate_event_slice_gives_zero_records(self):
        # Nothing appended since the last run: the slice is only the closing ']}'.
        stream, _, _ = self._open([b']}'], offset=5)
        assert list(ijson.items(stream, 'records.item')) == []

    def test_offset_zero_keeps_first_byte(self):
        stream, _, _ = self._open([b',x'])
        assert stream.read(10) == b',x'

    def test_read_never_returns_more_than_asked(self):
        stream, _, _ = self._open([b'x' * 10_000])
        sizes = []
        while chunk := stream.read(64):
            sizes.append(len(chunk))
        assert max(sizes) <= 64
        assert sum(sizes) == 10_000

    def test_chunks_are_pulled_lazily(self):
        stream, _, downloader = self._open([b'a' * 100, b'b' * 100, b'c' * 100])
        assert downloader.pulled == 0
        assert stream.read(50) == b'a' * 50
        assert downloader.pulled == 1

    def test_empty_chunks_are_skipped(self):
        stream, _, _ = self._open([b'', b'ab', b'', b'cd'])
        assert stream.read(10) + stream.read(10) == b'abcd'
        assert stream.read(10) == b''

    def test_empty_stream_returns_empty_read(self):
        stream, _, _ = self._open([])
        assert stream.read(10) == b''

    def test_negative_offset_is_rejected(self):
        with pytest.raises(ValueError):
            self._open([b''], offset=-1)

    def test_full_read_tracks_end_size_and_is_complete(self):
        data = (DATA / 'pt1h_snapshot1.json').read_bytes()
        stream, _, _ = self._open([data[i : i + 1000] for i in range(0, len(data), 1000)])
        stream.readall()
        assert (stream.offset, stream.size, stream.end, stream.tail) == (0, len(data), len(data), b']}')
        assert stream.complete

    def test_resume_end_counts_blob_bytes_not_the_added_prefix(self):
        old = (DATA / 'pt1h_snapshot1.json').read_bytes()
        new = (DATA / 'pt1h_snapshot2.json').read_bytes()
        offset = len(old) - 2
        stream, _, _ = self._open([new[offset:]], offset=offset)
        stream.readall()
        assert (stream.size, stream.end) == (len(new), len(new))
        assert stream.complete

    def test_partial_read_is_not_complete(self):
        stream, _, _ = self._open([b'{"records":[{"a":1}', b']}'])
        stream.read(5)
        assert not stream.complete

    def test_tail_spans_two_chunks(self):
        stream, _, _ = self._open([b'{"records":[1]', b'}'])
        stream.readall()
        assert stream.tail == b']}' and stream.complete

    def test_bytes_after_closing_brackets_are_not_complete(self):
        stream, _, _ = self._open([b'{"records":[{"a":1}]}\n'])
        stream.readall()
        assert stream.end == stream.size and not stream.complete

    def test_bad_offset_error_is_a_value_error(self):
        from blob_reader import BadOffsetError

        stream, _, _ = self._open([b'x'], offset=5)
        with pytest.raises(BadOffsetError):
            stream.read()
        assert issubclass(BadOffsetError, ValueError)  # older callers that catch ValueError still work

    def test_416_at_offset_becomes_bad_offset_error(self):
        from azure.core.exceptions import HttpResponseError
        from blob_reader import BadOffsetError

        error = HttpResponseError('InvalidRange')
        error.status_code = 416
        with patch('blob_reader.BlobClient') as blob_client:
            blob_client.from_blob_url.return_value.download_blob.side_effect = error
            with pytest.raises(BadOffsetError):
                open_blob_stream(self.URL, 'cred', offset=500)

    def test_other_http_errors_pass_through(self):
        from azure.core.exceptions import ResourceNotFoundError

        with patch('blob_reader.BlobClient') as blob_client:
            blob_client.from_blob_url.return_value.download_blob.side_effect = ResourceNotFoundError('gone')
            with pytest.raises(ResourceNotFoundError):
                open_blob_stream(self.URL, 'cred', offset=500)

    def test_ijson_parses_real_file_through_stream(self):
        raw = (DATA / 'test_valid_PT1H.json').read_bytes()
        chunks = [raw[i : i + 1000] for i in range(0, len(raw), 1000)]
        stream, _, _ = self._open(chunks)
        records = list(ijson.items(stream, 'records.item'))
        assert records == json.loads(raw)['records']


class TestEnvNumber:
    """Number app settings: a typo must not stop the app (int('abc') at import fails the whole app)."""

    @pytest.mark.parametrize(('value', 'expected'), [('7', 7), (' 7 ', 7), ('2.5', 2.5)])
    def test_good_value_is_used(self, monkeypatch, value, expected):
        monkeypatch.setenv('X', value)
        default = 3.0 if isinstance(expected, float) else 3
        assert env_number('X', default) == expected

    def test_unset_uses_the_default_quietly(self, monkeypatch, caplog):
        monkeypatch.delenv('X', raising=False)
        assert env_number('X', 3) == 3
        assert caplog.records == []

    @pytest.mark.parametrize('value', ['', 'abc', '1.5', '0', '-1', 'nan', 'inf'])
    def test_bad_empty_or_not_positive_warns_and_uses_the_default(self, monkeypatch, caplog, value):
        # '1.5' for an int setting: int('1.5') fails. 0 retries would skip the send and report success.
        monkeypatch.setenv('X', value)
        with caplog.at_level(logging.WARNING):
            assert env_number('X', 3) == 3
        assert [r.levelno for r in caplog.records] == [logging.WARNING]
        assert 'X' in caplog.text
        assert '3' in caplog.text

    def test_float_setting_rejects_nan_and_inf(self, monkeypatch):
        for value in ('nan', 'inf'):
            monkeypatch.setenv('X', value)
            assert env_number('X', 10.0) == 10.0
