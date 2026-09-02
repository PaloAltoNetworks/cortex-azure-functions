"""blob_reader against a REAL Azure storage account. Skipped unless LIVE_STORAGE_ACCOUNT is set.

Run (needs `az login` and Storage Blob Data Contributor on the account):
    LIVE_STORAGE_ACCOUNT=<your-test-account> python -m pytest tests/test_blob_reader_live.py -v -m live

Behind a TLS-inspecting corporate proxy (CERTIFICATE_VERIFY_FAILED: "self-signed certificate in chain" or
"Missing Authority Key Identifier" — Python 3.13 checks certificates more strictly than macOS does):
    python -m pip install truststore
truststore makes Python use the macOS certificate check, like curl and browsers. It is used automatically
below when installed. Verification stays ON. truststore is a local test helper only, not an app dependency.

Each run creates its own container and deletes it at the end.
Appends are done the way flow logs do it: re-commit the block list with the last ']}' block replaced.
"""

import json
import os
import uuid
from pathlib import Path
from unittest.mock import patch

import ijson
import pytest
from blob_reader import open_blob_stream

try:  # see docstring: trust the OS certificate store (corporate TLS proxy)
    import truststore

    truststore.inject_into_ssl()
except ImportError:
    pass

ACCOUNT = os.environ.get('LIVE_STORAGE_ACCOUNT')
DATA = Path(__file__).parent / 'data'
OLD = (DATA / 'pt1h_snapshot1.json').read_bytes()
NEW = (DATA / 'pt1h_snapshot2.json').read_bytes()

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not ACCOUNT, reason='set LIVE_STORAGE_ACCOUNT to run against real Azure'),
]

# No retries, short timeouts: show the real error at once instead of hanging in SDK backoff.
FAST = {'retry_total': 0, 'connection_timeout': 10, 'read_timeout': 30}


@pytest.fixture(autouse=True)
def fast_blob_client():
    from azure.storage.blob import BlobClient

    real = BlobClient.from_blob_url

    def fast(url, credential=None, **kw):
        return real(url, credential=credential, **{**FAST, **kw})

    with patch('blob_reader.BlobClient.from_blob_url', side_effect=fast):
        yield real


@pytest.fixture(scope='module')
def credential():
    # `az login` token directly. DefaultAzureCredential probes managed identity first and can hang on a laptop.
    from azure.identity import AzureCliCredential

    proxies = {k: v for k, v in os.environ.items() if 'proxy' in k.lower()}
    print(f'\n[live] account={ACCOUNT} proxies={proxies or "none"}')
    cred = AzureCliCredential(process_timeout=30)
    cred.get_token('https://storage.azure.com/.default')  # fail here, clearly, if not logged in
    print('[live] got storage token from az CLI')
    return cred


@pytest.fixture(scope='module')
def container(credential):
    from azure.storage.blob import BlobServiceClient

    service = BlobServiceClient(f'https://{ACCOUNT}.blob.core.windows.net', credential=credential, **FAST)
    client = service.create_container(f'blobreader-live-{uuid.uuid4().hex[:8]}')
    print(f'[live] created container {client.container_name}')
    yield client
    client.delete_container()


def _flow_log_blob(container, name):
    """Write OLD in one Put Blob.

    Azure flow logs append with Put Block + Put Block List. The corporate proxy blocks `?comp=block`
    (tested with curl too), so we write whole files instead. The reader sees the same bytes either way.
    """
    blob = container.get_blob_client(name)
    blob.upload_blob(OLD)
    return blob


def _append_like_flow_logs(blob):
    """Make the blob equal NEW: same first len(OLD)-2 bytes, ']}' replaced by ',{new records}]}', new etag."""
    blob.upload_blob(NEW, overwrite=True)


def _records(stream):
    return list(ijson.items(stream, 'records.item'))


def test_full_read_parses_every_record(container, credential):
    blob = _flow_log_blob(container, 'full/PT1H.json')
    assert _records(open_blob_stream(blob.url, credential)) == json.loads(OLD)['records']


def test_resume_after_real_append_gives_only_new_records(container, credential):
    blob = _flow_log_blob(container, 'resume/PT1H.json')
    _append_like_flow_logs(blob)
    assert blob.get_blob_properties().size == len(NEW)
    new_records = json.loads(NEW)['records'][len(json.loads(OLD)['records']) :]
    assert new_records  # the snapshots really differ
    assert _records(open_blob_stream(blob.url, credential, offset=len(OLD) - 2)) == new_records


def test_resume_with_nothing_new_gives_zero_records(container, credential):
    blob = _flow_log_blob(container, 'dup/PT1H.json')
    assert _records(open_blob_stream(blob.url, credential, offset=len(OLD) - 2)) == []


def test_append_during_read_goes_on_and_reads_the_new_records(container, credential):
    """Real Azure answers 412 to the next pinned chunk; the reader goes on from the current byte."""
    blob = _flow_log_blob(container, 'race/PT1H.json')
    with patch('blob_reader.BLOB_FIRST_GET_BYTES', 1024), patch('blob_reader.BLOB_CHUNK_BYTES', 1024):
        stream = open_blob_stream(blob.url, credential)  # force several GETs on a small file
        first = stream.read(10)
        _append_like_flow_logs(blob)  # etag changes between our chunks
        rest = stream.readall()
    assert first + rest == NEW
    assert stream.complete and stream.size == len(NEW)


def test_empty_blob_reads_as_empty(container, credential):
    blob = container.get_blob_client('empty/PT1H.json')
    blob.upload_blob(b'')
    assert open_blob_stream(blob.url, credential).readall() == b''


def test_offset_at_end_of_file_is_rejected_by_azure(container, credential):
    from blob_reader import BadOffsetError

    blob = _flow_log_blob(container, 'eof/PT1H.json')
    with pytest.raises(BadOffsetError):  # Azure 416
        open_blob_stream(blob.url, credential, offset=len(OLD))


def test_real_blob_size_and_complete(container, credential):
    from blob_reader import blob_size

    blob = _flow_log_blob(container, 'size/PT1H.json')
    stream = open_blob_stream(blob.url, credential)
    stream.readall()
    assert stream.size == stream.end == blob_size(blob.url, credential) == len(OLD)
    assert stream.complete


def test_resume_after_real_append_is_complete_at_new_size(container, credential):
    blob = _flow_log_blob(container, 'resume-size/PT1H.json')
    _append_like_flow_logs(blob)
    stream = open_blob_stream(blob.url, credential, offset=len(OLD) - 2)
    stream.readall()
    assert (stream.size, stream.end, stream.complete) == (len(NEW), len(NEW), True)


def test_missing_blob_raises_not_found(container, credential):
    from azure.core.exceptions import ResourceNotFoundError

    with pytest.raises(ResourceNotFoundError):
        open_blob_stream(f'{container.url}/nope/PT1H.json', credential)


def test_url_encoded_name_from_event_is_readable(container, credential):
    # Event Grid sends data.url percent-encoded; the SDK must accept it as-is.
    blob = container.get_blob_client('flowLogResourceID=/A B/PT1H.json')
    blob.upload_blob(b'{"records":[]}')
    assert '%20' in blob.url
    assert open_blob_stream(blob.url, credential).readall() == b'{"records":[]}'
