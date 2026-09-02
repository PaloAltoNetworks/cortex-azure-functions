"""blob_reader against the real Azure SDK. Only the HTTP call (requests.Session.send) is faked.

Shows how the SDK really behaves: range headers, etag pinning (412), empty blobs, offsets at EOF.
Event samples are copied from Microsoft's azure-eventgrid 4.20.0 test mocks (tests/_mocks.py).
"""

import io
import json
import re
from pathlib import Path
from unittest.mock import patch

import ijson
import pytest
import requests
import urllib3
from azure.core.credentials import AccessToken
from azure.core.exceptions import ResourceModifiedError
from blob_reader import BadOffsetError, blob_size, open_blob_stream, parse_event

DATA = Path(__file__).parent / 'data'
URL = 'https://acct.blob.core.windows.net/insights-logs-flowlogflowevent/x/PT1H.json'

# Microsoft sample, Event Grid schema (azure-eventgrid tests/_mocks.py: eg_storage_dict).
MS_EVENTGRID_SAMPLE = {
    'id': 'bbab6625-dc56-4b22-abeb-afcc72e5290c',
    'subject': '/blobServices/default/containers/oc2d2817345i200097container/blobs/oc2d2817345i20002296blob',
    'data': {
        'api': 'PutBlockList',
        'clientRequestId': '6d79dbfb-0e37-4fc4-981f-442c9ca65760',
        'requestId': '831e1650-001e-001b-66ab-eeb76e000000',
        'eTag': '0x8D4BCC2E4835CD0',
        'contentType': 'application/octet-stream',
        'contentLength': 524288,
        'blobType': 'BlockBlob',
        'url': 'https://oc2d2817345i60006.blob.core.windows.net/oc2d2817345i200097container/oc2d2817345i20002296blob',
        'sequencer': '00000000000004420000000000028963',
        'storageDiagnostics': {'batchId': 'b68529f3-68cd-4744-baa4-3c0498ec19f0'},
    },
    'eventType': 'Microsoft.Storage.BlobCreated',
    'dataVersion': '2.0',
    'metadataVersion': '1',
    'eventTime': '2020-08-07T02:28:23.867525Z',
    'topic': '/subscriptions/faa080af-c1d8-40ad-9cce-e1a450ca5b57/resourceGroups/t-swpill-test/providers/Microsoft.EventGrid/topics/eventgridegsub',
}

# Same event in CloudEvents 1.0 schema (azure-eventgrid tests/_mocks.py: cloud_storage_dict).
MS_CLOUDEVENT_SAMPLE = {
    'id': 'a0517898-9fa4-4e70-b4a3-afda1dd68672',
    'source': '/subscriptions/{subscription-id}/resourceGroups/{resource-group}/providers/Microsoft.Storage/storageAccounts/{storage-account}',
    'data': MS_EVENTGRID_SAMPLE['data'],
    'type': 'Microsoft.Storage.BlobCreated',
    'time': '2020-08-07T01:11:49.765846Z',
    'specversion': '1.0',
}


# All 16 Event Grid-schema examples from learn.microsoft.com/azure/event-grid/event-schema-blob-storage
# (source: MicrosoftDocs/azure-docs articles/event-grid/event-schema-blob-storage.md).
MS_DOCS_EVENTS = json.loads((DATA / 'ms_docs_eventgrid_events.json').read_text())
DOCS_CREATED = {k: v for k, v in MS_DOCS_EVENTS.items() if v['eventType'] == 'Microsoft.Storage.BlobCreated'}
DOCS_OTHER = {k: v for k, v in MS_DOCS_EVENTS.items() if v['eventType'] != 'Microsoft.Storage.BlobCreated'}


class TestParseEventOnMicrosoftDocs:
    def test_docs_fixture_has_all_examples(self):
        assert len(MS_DOCS_EVENTS) == 16
        assert len(DOCS_CREATED) == 3  # Blob Storage, Data Lake Gen2, SFTP

    @pytest.mark.parametrize('name', sorted(DOCS_CREATED))
    def test_every_documented_blob_created_event_parses(self, name):
        event = DOCS_CREATED[name]
        parsed = parse_event(event)
        assert parsed.blob_url == event['data']['url']
        assert parsed.content_length == event['data']['contentLength']
        assert parsed.blob_name.split('/')[0] in ('testcontainer', 'my-file-system')

    @pytest.mark.parametrize('name', sorted(DOCS_OTHER))
    def test_every_other_documented_event_type_is_skipped(self, name):
        # Deleted / Renamed / TierChanged / Directory* / AsyncOperationInitiated: never read a blob for these.
        assert parse_event(DOCS_OTHER[name]) is None

    @pytest.mark.parametrize(
        'name',
        [
            'dls: Microsoft.Storage.BlobCreated event (Data Lake Storage Gen2)',
            'sftp: Microsoft.Storage.BlobCreated event (SFTP)',
        ],
    )
    def test_documented_zero_length_create_is_returned_for_caller_to_skip(self, name):
        # Docs: Data Lake CreateFile and SFTP SftpCommit examples have contentLength 0 — the caller skips, not reads.
        assert parse_event(MS_DOCS_EVENTS[name]).content_length == 0


class TestParseEventOnMicrosoftSamples:
    def test_eventgrid_schema_sample_parses(self):
        event = parse_event(MS_EVENTGRID_SAMPLE)
        assert event.blob_name == 'oc2d2817345i200097container/oc2d2817345i20002296blob'
        assert event.content_length == 524288

    def test_cloudevents_schema_is_skipped_with_warning(self, caplog):
        # The subscription delivers EventGridSchema. If CloudEvents is configured by mistake, we skip loudly, not crash.
        assert parse_event(MS_CLOUDEVENT_SAMPLE) is None
        assert 'eventType' in caplog.text

    def test_event_list_body_is_not_an_event(self):
        # Event Grid -> Event Hub can deliver a JSON array. The trigger unpacks it; parse_event refuses the list.
        assert parse_event([MS_EVENTGRID_SAMPLE]) is None

    def test_data_lake_dfs_url_parses(self):
        # Hierarchical-namespace accounts report the dfs endpoint in data.url.
        event = json.loads(json.dumps(MS_EVENTGRID_SAMPLE))
        event['data']['api'] = 'FlushWithClose'
        event['data']['url'] = 'https://acct.dfs.core.windows.net/insights-logs-flowlogflowevent/x/PT1H.json'
        assert parse_event(event).blob_name == 'insights-logs-flowlogflowevent/x/PT1H.json'

    @pytest.mark.parametrize(
        ('path', 'name'),
        [
            ('c/caf%C3%A9.json', 'c/café.json'),  # UTF-8 percent-encoding
            ('c/a+b.json', 'c/a+b.json'),  # '+' is a plus in a path, not a space
            ('c/a%20b.json', 'c/a b.json'),
            ('c/flowLogResourceID=/X/PT1H.json', 'c/flowLogResourceID=/X/PT1H.json'),  # '=' as in real flow-log paths
        ],
    )
    def test_blob_name_decoding(self, path, name):
        event = json.loads(json.dumps(MS_EVENTGRID_SAMPLE))
        event['data']['url'] = f'https://acct.blob.core.windows.net/{path}'
        assert parse_event(event).blob_name == name


class _FakeBlobService:
    """Serves one blob over x-ms-range like Azure does. Records (range, If-Match, Authorization) per call."""

    def __init__(self, data, fail_at_call=None, appended=None):
        """fail_at_call: that call answers 412. appended: the blob's bytes from then on (a real append), new ETag."""
        self.data, self.fail_at_call, self.appended, self.calls = data, fail_at_call, appended, []
        self.etag = '"0x1"'

    def send(self, session, req, **kwargs):
        rng = req.headers.get('x-ms-range')
        self.calls.append((rng, req.headers.get('If-Match'), req.headers.get('Authorization')))
        r = requests.Response()
        r.request, r.url = req, req.url
        if len(self.calls) == self.fail_at_call and self.appended is not None:
            self.data, self.etag = self.appended, '"0x2"'
        r.headers.update({'ETag': self.etag, 'x-ms-blob-type': 'BlockBlob'})
        body = b''
        if rng is None:  # plain GET: whole blob, 200
            start, end = 0, -1
        else:
            start, end = map(int, re.fullmatch(r'bytes=(\d+)-(\d+)', rng).groups())
        if_match = req.headers.get('If-Match')
        if rng is None:
            body = self.data
            r.status_code = 200
        elif len(self.calls) == self.fail_at_call or (if_match and if_match != self.etag):
            r.status_code = 412  # blob was appended after the first GET
            r.headers['x-ms-error-code'] = 'ConditionNotMet'
        elif start >= len(self.data):
            r.status_code = 416
            r.headers['x-ms-error-code'] = 'InvalidRange'
            r.headers['Content-Range'] = f'bytes */{len(self.data)}'
        else:
            end = min(end, len(self.data) - 1)
            body = self.data[start : end + 1]
            r.status_code = 206
            r.headers['Content-Range'] = f'bytes {start}-{end}/{len(self.data)}'
        r.headers['Content-Length'] = str(len(body))
        r.raw = urllib3.HTTPResponse(
            body=io.BytesIO(body), preload_content=False, status=r.status_code, headers=r.headers
        )
        return r


class _Cred:
    def get_token(self, *scopes, **kwargs):
        return AccessToken('fake-token', 9999999999)


@pytest.fixture
def blob_service():
    """Small SDK chunk sizes (first GET 64 B, then 32 B) so tests cross many chunk borders."""

    def serve(data, fail_at_call=None, appended=None):
        service = _FakeBlobService(data, fail_at_call, appended)
        patches = [
            patch.object(requests.Session, 'send', lambda session, req, **kw: service.send(session, req, **kw)),
            patch('blob_reader.BLOB_FIRST_GET_BYTES', 64),
            patch('blob_reader.BLOB_CHUNK_BYTES', 32),
        ]
        for p in patches:
            p.start()
        serve.patches += patches
        return service

    serve.patches = []
    yield serve
    for p in serve.patches:
        p.stop()


class TestOpenBlobStreamWithRealSdk:
    def test_full_read_of_real_file_parses_every_record(self, blob_service):
        data = (DATA / 'pt1h_snapshot1.json').read_bytes()
        blob_service(data)
        records = list(ijson.items(open_blob_stream(URL, _Cred()), 'records.item'))
        assert len(records) == len(json.loads(data)['records'])

    def test_resume_on_real_snapshots_gives_only_new_records(self, blob_service):
        old = (DATA / 'pt1h_snapshot1.json').read_bytes()
        new = (DATA / 'pt1h_snapshot2.json').read_bytes()
        service = blob_service(new)
        records = list(ijson.items(open_blob_stream(URL, _Cred(), offset=len(old) - 2), 'records.item'))
        assert records == json.loads(new)['records'][len(json.loads(old)['records']) :]
        assert service.calls[0][0].startswith(f'bytes={len(old) - 2}-')  # never re-downloads old bytes

    def test_sends_bearer_token_from_credential(self, blob_service):
        service = blob_service(b'{"records":[]}')
        open_blob_stream(URL, _Cred()).read()
        assert service.calls[0][2] == 'Bearer fake-token'  # identity auth, no account key

    def test_later_chunks_are_pinned_to_first_etag(self, blob_service):
        service = blob_service(b'x' * 200)
        open_blob_stream(URL, _Cred()).readall()
        assert service.calls[0][1] is None
        assert all(if_match == '"0x1"' for _, if_match, _ in service.calls[1:])

    @pytest.mark.parametrize('fail_at_call', [2, 3, 5])
    def test_append_during_read_goes_on_from_the_current_byte(self, blob_service, fail_at_call):
        """Review: a 412 used to fail the read, and the retry re-downloaded the whole slice. Now the read goes on."""
        old = (DATA / 'pt1h_snapshot1.json').read_bytes()
        new = (DATA / 'pt1h_snapshot2.json').read_bytes()
        service = blob_service(old, fail_at_call=fail_at_call, appended=new)
        stream = open_blob_stream(URL, _Cred())
        records = list(ijson.items(stream, 'records.item'))
        stream.read()
        assert records == json.loads(new)['records']
        assert (stream.size, stream.end, stream.complete) == (len(new), len(new), True)
        resumed = service.calls[fail_at_call]  # the call after the 412: a new download, no ETag
        assert resumed[1] is None and resumed[0].startswith(f'bytes={64 + 32 * (fail_at_call - 2)}-')
        assert (
            sum(int(c[0].split('-')[1]) - int(c[0][6:].split('-')[0]) + 1 for c in service.calls if c[0])
            < len(new) + 3 * 64
        )  # each byte downloaded about once

    def test_412_after_the_old_end_is_raised(self, blob_service):
        """The read already passed the old ']}': those bytes changed, so going on would mix two versions."""
        blob_service(b'x' * 97, fail_at_call=3, appended=b'x' * 300)  # 64 + 32 = 96 read, old ']}' at 95
        stream = open_blob_stream(URL, _Cred())
        with pytest.raises(ResourceModifiedError):
            stream.readall()

    def test_412_on_a_smaller_recreated_blob_is_raised(self, blob_service):
        blob_service(b'x' * 200, fail_at_call=2, appended=b'x' * 70)
        stream = open_blob_stream(URL, _Cred())
        with pytest.raises(ResourceModifiedError):
            stream.readall()

    def test_etag_changing_before_every_call_still_reads_each_byte_once(self, blob_service):
        """Worst case: a 412 on every pinned chunk. Each new download's first GET has no ETag, so the read moves on."""
        data = (DATA / 'pt1h_snapshot1.json').read_bytes()
        service = blob_service(data)
        send = service.send

        def new_version_every_call(session, req, **kw):
            service.etag = f'"{len(service.calls)}"'
            return send(session, req, **kw)

        service.send = new_version_every_call
        stream = open_blob_stream(URL, _Cred())
        assert stream.readall() == data
        assert stream.complete
        assert len(service.calls) <= 2 * (len(data) // 64 + 2)  # one good + one 412 call per 64 bytes, at most

    def test_dfs_url_is_read_the_same_way(self, blob_service):
        blob_service(b'{"records":[1]}')
        url = URL.replace('.blob.', '.dfs.')
        assert open_blob_stream(url, _Cred()).readall() == b'{"records":[1]}'

    def test_empty_blob_at_offset_zero_reads_as_empty(self, blob_service):
        # Azure answers 416 to a range GET on a 0-byte blob. The SDK only recovers when no range is asked.
        blob_service(b'')
        assert open_blob_stream(URL, _Cred()).readall() == b''

    def test_offset_at_end_of_file_raises_before_streaming(self, blob_service):
        # Azure answers 416. That means the file was re-created smaller: the caller reads from 0.
        blob_service(b'{"records":[]}')
        with pytest.raises(BadOffsetError):
            open_blob_stream(URL, _Cred(), offset=len(b'{"records":[]}'))

    def test_resume_reports_real_size_and_is_complete(self, blob_service):
        old = (DATA / 'pt1h_snapshot1.json').read_bytes()
        new = (DATA / 'pt1h_snapshot2.json').read_bytes()
        blob_service(new)
        stream = open_blob_stream(URL, _Cred(), offset=len(old) - 2)
        list(ijson.items(stream, 'records.item'))
        stream.read()  # drain, like function_app does
        assert (stream.size, stream.end, stream.complete) == (len(new), len(new), True)

    def test_full_read_reports_size_across_many_chunks(self, blob_service):
        data = (DATA / 'pt1h_snapshot1.json').read_bytes()
        service = blob_service(data)
        stream = open_blob_stream(URL, _Cred())
        stream.readall()
        assert len(service.calls) > 2  # first GET + several ranged GETs
        assert (stream.size, stream.end, stream.complete) == (len(data), len(data), True)

    def test_blob_size_is_one_head_request(self, blob_service):
        service = blob_service(b'{"records":[]}')
        assert blob_size(URL, _Cred()) == len(b'{"records":[]}')
        assert len(service.calls) == 1

    def test_close_stops_further_requests(self, blob_service):
        service = blob_service(b'x' * 200)
        stream = open_blob_stream(URL, _Cred())
        stream.read(10)
        made = len(service.calls)
        stream.close()
        assert len(service.calls) == made == 1  # only the first GET happened
