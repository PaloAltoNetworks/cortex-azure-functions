"""Event Grid event parsing and streaming blob reads for VNet flow logs."""

import io
import logging
import math
import os
from typing import NamedTuple
from urllib.parse import unquote, urlparse

import requests
from azure.core.exceptions import HttpResponseError, ResourceModifiedError
from azure.core.pipeline.transport import RequestsTransport
from azure.storage.blob import BlobClient


def env_number(name: str, default: int | float) -> int | float:
    """A positive number app setting, parsed as the type of `default`.

    Unset gives the default. A bad, empty, zero or negative value logs a WARNING and gives the default:
    a typo in one tuning setting must not stop the whole app (an error at import loads no function).
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = type(default)(raw.strip())
        if math.isfinite(value) and value > 0:
            return value
    except ValueError:
        pass
    logging.warning(f'App setting {name}={raw!r} is not a positive {type(default).__name__}. Using {default}.')
    return default


BLOB_CREATED = 'Microsoft.Storage.BlobCreated'
# SDK download sizes. The SDK defaults are 32 MiB (first GET) and 4 MiB (next GETs); one chunk is held in memory.
BLOB_FIRST_GET_BYTES = env_number('BLOB_FIRST_GET_BYTES', 4 * 1024 * 1024)
BLOB_CHUNK_BYTES = env_number('BLOB_CHUNK_BYTES', 1024 * 1024)
# One HTTP session for every blob client: connections (TCP + TLS) are reused across events.
_TRANSPORT = RequestsTransport(session=requests.Session(), session_owner=False)
# Put in front of a slice that starts mid-array (offset > 0), so ijson sees a valid document.
RECORDS_PREFIX = b'{"records":['


class BadOffsetError(ValueError):
    """The saved offset does not fit the blob: the file was re-created, or the offset is wrong."""


class BlobEvent(NamedTuple):
    blob_name: str  # '<container>/<path>' — same string the old blob trigger used as checkpoint key
    blob_url: str
    content_length: int


def parse_event(event) -> BlobEvent | None:
    """Turn one Event Grid BlobCreated event into a BlobEvent, or None to skip it.

    Every api (PutBlob, PutBlockList, ...) is accepted on purpose: each append must be read.
    """
    if not isinstance(event, dict):
        logging.warning(f'Skipping event: not a JSON object ({type(event).__name__})')
        return None
    event_type = event.get('eventType')
    if event_type != BLOB_CREATED:
        logging.warning(f'Skipping event {event.get("id")}: eventType {event_type!r} is not {BLOB_CREATED}')
        return None
    data = event.get('data')
    if not isinstance(data, dict):
        logging.warning(f'Skipping event {event.get("id")}: no data')
        return None

    url = data.get('url')
    if not isinstance(url, str) or not url:
        logging.warning(f'Skipping event {event.get("id")}: missing data.url')
        return None
    length = data.get('contentLength')
    if type(length) is not int or length < 0:  # bool is an int subclass; reject it too
        logging.warning(f'Skipping event {event.get("id")}: invalid data.contentLength {length!r}')
        return None

    # Path only, so this works on every Azure cloud (no host-name split).
    parsed = urlparse(url)
    blob_name = unquote(parsed.path).lstrip('/')
    container, _, path = blob_name.partition('/')
    if parsed.scheme != 'https' or not parsed.netloc or not container or not path:
        logging.warning(f'Skipping event {event.get("id")}: data.url is not an https blob URL: {url}')
        return None
    return BlobEvent(blob_name, url, length)


class _ChunkStream(io.RawIOBase):
    """File-like view over an iterator of byte chunks. Holds at most one chunk in memory."""

    def __init__(self, chunks):
        self._chunks = chunks
        self._buf = memoryview(b'')

    def readable(self):
        return True

    def close(self):
        """Stop the download. The SDK fetches lazily, so dropping the iterator means no more HTTP calls."""
        if hasattr(self._chunks, 'close'):
            self._chunks.close()
        self._chunks = iter(())
        self._buf = memoryview(b'')
        super().close()

    def readinto(self, b):
        if self.closed:  # RawIOBase.read() does not check this itself
            raise ValueError('I/O operation on closed file')
        while not self._buf:
            chunk = next(self._chunks, None)
            if chunk is None:
                return 0
            self._buf = memoryview(chunk)
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n


class BlobStream(_ChunkStream):
    """Parseable view of blob bytes [offset, size). Tracks how far the read got, so the caller can save the next offset.

    end:  blob position just after the last raw byte read (the added RECORDS_PREFIX is not counted).
    tail: the last 2 raw bytes read. A complete flow-log file ends with ']}'.
    """

    def __init__(self, chunks, offset: int, size: int):
        self.offset, self.size, self.end, self.tail = offset, size, offset, b''
        raw = self._track(chunks)
        super().__init__(_as_records_document(raw, offset) if offset else raw)

    def _track(self, chunks):
        for chunk in chunks:
            self.end += len(chunk)
            self.tail = (self.tail + chunk[-2:])[-2:]  # never copies the whole chunk
            yield chunk

    @property
    def complete(self) -> bool:
        """True when every byte up to `size` was read and the file ends with ']}'."""
        return self.end == self.size and self.tail == b']}'


def _client(blob_url: str, credential) -> BlobClient:
    return BlobClient.from_blob_url(
        blob_url,
        credential=credential,
        transport=_TRANSPORT,
        max_single_get_size=BLOB_FIRST_GET_BYTES,
        max_chunk_get_size=BLOB_CHUNK_BYTES,
    )


def open_blob_stream(blob_url: str, credential, offset: int = 0) -> BlobStream:
    """Stream a blob from `offset` to EOF in SDK chunks; never loads the whole blob.

    offset > 0 is a saved position just before the closing ']}'. The slice there is
    ',{...},{...}]}' (new records) or ']}' (nothing new). It is turned into valid JSON:
    RECORDS_PREFIX + slice without its leading ','.
    A slice that is empty, does not start with ',' or ']', or starts past the end (HTTP 416) raises
    BadOffsetError: the file was re-created. The caller then reads from 0.
    An append during the read (HTTP 412) does not stop it: see _resume_on_append.
    Close the stream (or use `with`) to stop the download early.
    `credential` is the module-level ManagedIdentityCredential in production.
    """
    if offset < 0:
        raise ValueError(f'offset must be >= 0, got {offset}')
    blob = _client(blob_url, credential)
    try:
        # offset=None, not 0: only then does the SDK handle a 0-byte blob (Azure answers 416 to any range on it).
        downloader = blob.download_blob(offset=offset or None)
    except HttpResponseError as e:
        if offset and e.status_code == 416:
            raise BadOffsetError(f'offset {offset} is past the end of the blob') from e
        raise
    # downloader.size = bytes from offset to the end, at the etag of the first GET (later chunks are pinned to it).
    stream = BlobStream(_resume_on_append(blob, downloader, lambda: stream), offset, offset + downloader.size)
    return stream


def _resume_on_append(blob, downloader, get_stream):
    """Yield the chunks of `downloader`. On HTTP 412 (the blob changed after the first GET), go on from the
    current byte with a new download instead of failing. The parser sees one unbroken byte stream.

    Safe because an append keeps every byte before the old closing ']}' (the offset resume relies on the same fact).
    Not safe, so the 412 is raised: the read already reached the old ']}', or the blob is now smaller (re-created).
    Always ends: the first GET of each new download has no ETag condition, so it returns new bytes.
    """
    while True:
        try:
            yield from downloader.chunks()
            return
        except ResourceModifiedError:
            stream = get_stream()
            at, old_size = stream.end, stream.size
            if at > old_size - 2:
                raise
            downloader = blob.download_blob(offset=at)
            if at + downloader.size < old_size:
                raise
            stream.size = at + downloader.size
            logging.info(f'{blob.blob_name}: appended during the read; going on from byte {at} (size {stream.size})')


def blob_size(blob_url: str, credential) -> int:
    """Current blob size in bytes (one HEAD request). Raises ResourceNotFoundError if the blob is gone."""
    return _client(blob_url, credential).get_blob_properties().size


def _as_records_document(chunks, offset):
    """Yield RECORDS_PREFIX, then the chunks with the leading ',' removed.

    A valid saved offset always points at ',' (new records) or ']' (nothing new). Anything else means a
    wrong offset; it could still parse (e.g. just after a mid-file comma) and re-send old records, and
    Cortex does not deduplicate. So fail loudly instead.
    """
    chunks = iter(chunks)
    first = next((c for c in chunks if c), None)  # check for data before yielding anything
    if first is None:
        raise BadOffsetError(f'empty slice at offset {offset}: nothing to read after the saved position')
    if first[:1] not in (b',', b']'):
        raise BadOffsetError(f'bad offset {offset}: slice starts with {first[:1]!r}, expected "," or "]"')
    yield RECORDS_PREFIX
    yield first[1:] if first[:1] == b',' else first
    yield from chunks
