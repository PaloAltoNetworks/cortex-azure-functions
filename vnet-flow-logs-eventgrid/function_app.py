import gzip
import json
import logging
import os
import time
from io import BytesIO
from typing import List  # noqa: UP035 - the Functions loader rejects list[...]
from urllib.parse import urlparse

import azure.functions as func
import ijson
import requests
from azure.core.exceptions import ResourceNotFoundError
from azure.identity import ManagedIdentityCredential
from blob_reader import BadOffsetError, BlobEvent, blob_size, env_number, open_blob_stream, parse_event
from checkpoint import CheckpointManager, get_checkpoint_manager

# The SDK logs every HTTP request and response at INFO: ~60% of the log volume, and it hides real errors.
logging.getLogger('azure.core.pipeline.policies.http_logging_policy').setLevel(logging.WARNING)

app = func.FunctionApp()
logging.info('FunctionApp instance created. Starting discovery...')

# Configuration. Number settings use env_number: a bad value logs a WARNING and uses the default.
CORTEX_HTTP_ENDPOINT = os.environ.get('CORTEX_HTTP_ENDPOINT')
CORTEX_ACCESS_TOKEN = os.environ.get('CORTEX_ACCESS_TOKEN')
CORTEX_MAX_PAYLOAD_SIZE_BYTES = env_number('MAX_PAYLOAD_SIZE', 10 * 1000000)
HTTP_MAX_RETRIES = env_number('HTTP_MAX_RETRIES', 3)
RETRY_INTERVAL = env_number('RETRY_INTERVAL', 2000)  # ms
BATCH_SIZE = env_number('BATCH_SIZE', 1000)  # flow tuples per payload
# During a long read, save progress at most this often (one table write; a 1 GB file has ~15,000 batches).
PROGRESS_SAVE_SECONDS = env_number('PROGRESS_SAVE_SECONDS', 60)
# Cortex POST (connect, read) timeout in seconds. Without one, requests waits forever.
CORTEX_CONNECT_TIMEOUT = env_number('CORTEX_CONNECT_TIMEOUT', 10.0)
CORTEX_READ_TIMEOUT = env_number('CORTEX_READ_TIMEOUT', 120.0)
# Bytes per read when draining the rest of a blob after the last record.
DRAIN_READ_BYTES = env_number('DRAIN_READ_BYTES', 64 * 1024)

# Only blobs in this account and container are read (open_blob_stream sends our token to the URL host).
TARGET_STORAGE_ACCOUNT_NAME = os.environ.get('TARGET_STORAGE_ACCOUNT_NAME')
STORAGE_ENDPOINT_SUFFIX = os.environ.get('STORAGE_ENDPOINT_SUFFIX', 'core.windows.net')
CONTAINER_NAME = os.environ.get('CONTAINER_NAME')

# The function app's system-assigned identity reads the customer blobs and the checkpoint table.
_credential = ManagedIdentityCredential()

# Checkpoint configuration. CHECKPOINT_CONNECTION is for local runs (Azurite) only.
CHECKPOINT_TABLE_URL = os.environ.get('CHECKPOINT_TABLE_URL')
CHECKPOINT_CONNECTION = os.environ.get('CHECKPOINT_CONNECTION')
CHECKPOINT_TABLE_NAME = os.environ.get('CHECKPOINT_TABLE_NAME', 'vnetflowcheckpoints')
CHECKPOINT_RETENTION_DAYS = env_number('CHECKPOINT_RETENTION_DAYS', 30)

# HTTP status codes that should not be retried (auth errors will never succeed on retry)
NON_RETRYABLE_STATUS_CODES = {401, 403}


class NonRetryableError(Exception):
    """Raised for errors that should not be retried (e.g. auth failures)."""

    pass


class _PayloadError(Exception):
    """Cortex rejected this payload only (413 too large, or 400 with a JSON body). Other payloads still work."""

    def __init__(self, status: int, detail: str):
        super().__init__(f'HTTP {status}: {detail}')
        self.status = status


def _retry_setting(name: str, default: str, kind: str) -> str:
    """A retry policy app setting. A bad value logs a WARNING and uses the default.

    Without this check, the Functions worker parses the value at indexing, a bad value fails there,
    and no function loads (seen on Azure with RETRY_MAX_COUNT=abc). kind: 'count' (-1 or >= 0) or 'interval'.
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    value = raw.strip()
    try:
        if kind == 'count':
            ok = int(value) >= -1
        else:
            time.strptime(value, '%H:%M:%S')
            ok = True
    except ValueError:
        ok = False
    if ok:
        return value
    logging.warning(f'App setting {name}={raw!r} is not a valid retry {kind}. Using {default}.')
    return default


def _seconds(hh_mm_ss: str) -> int:
    h, m, s = (int(part) for part in hh_mm_ss.split(':'))
    return h * 3600 + m * 60 + s


# HH:MM:SS only, so below 24 h: that is the format the Functions docs give. The cap is meant to be minutes.
_RETRY_MIN = _retry_setting('RETRY_MIN_INTERVAL', '00:00:10', 'interval')
_RETRY_MAX = _retry_setting('RETRY_MAX_INTERVAL', '00:10:00', 'interval')
if _seconds(_RETRY_MIN) > _seconds(_RETRY_MAX):  # min above max makes no sense; do not hand it to the host
    logging.warning(
        f'RETRY_MIN_INTERVAL={_RETRY_MIN} is above RETRY_MAX_INTERVAL={_RETRY_MAX}. Using 00:00:10 and 00:10:00.'
    )
    _RETRY_MIN, _RETRY_MAX = '00:00:10', '00:10:00'

logging.info('Registering vnet_flow_log_trigger...')


# A failure raises, the host retries the WHOLE batch and holds the Event Hub checkpoint.
# -1 = retry until it works: a limit drops the event, and a file is only read again on its
# next write, so after a long Cortex outage the end of a finished file would never be sent.
# Retries stop only when the event leaves the hub (messageRetentionInDays in the template).
# The 10 min cap keeps a week-long outage to about 1,000 runs per partition; catch-up starts
# at most 10 min after Cortex is back.
# Decorators run when the host indexes the app, so app settings work here.
@app.retry(
    strategy='exponential_backoff',
    max_retry_count=_retry_setting('RETRY_MAX_COUNT', '-1', 'count'),
    minimum_interval=_RETRY_MIN,
    maximum_interval=_RETRY_MAX,
)
@app.event_hub_message_trigger(
    arg_name='events',
    event_hub_name='vnet-flow-events',
    connection='EventHubConnection',
    consumer_group='cortex-function',
    cardinality='many',
)
def vnet_flow_log_trigger(events: List[func.EventHubEvent]):  # noqa: UP006
    """
    Event Hub trigger entry point. Each message holds one Event Grid event or a list of them.

    Events are handled in order. Any failure raises, so the host retries the whole batch; events
    that already finished saved their checkpoint, so on the retry they send nothing again.
    """
    # Raise, not return: a return acks the batch and drops it. The retry policy keeps the events in the hub
    # until the app setting is fixed (a settings change restarts the app).
    missing = [
        name
        for name, value in (
            ('CORTEX_HTTP_ENDPOINT', CORTEX_HTTP_ENDPOINT),
            ('CORTEX_ACCESS_TOKEN', CORTEX_ACCESS_TOKEN),
            ('TARGET_STORAGE_ACCOUNT_NAME', TARGET_STORAGE_ACCOUNT_NAME),
            ('CONTAINER_NAME', CONTAINER_NAME),
        )
        if not value
    ]
    if missing:
        raise RuntimeError(f'missing app setting(s): {", ".join(missing)}. Events wait in the hub until set.')

    # One read per blob: the event with the largest length covers the smaller ones (they would only cost a HEAD).
    latest: dict[str, BlobEvent] = {}
    for message in events:
        for blob_event in _blob_events(message):
            if _is_target_blob(blob_event):
                seen = latest.get(blob_event.blob_name)
                if seen is None or blob_event.content_length > seen.content_length:
                    latest[blob_event.blob_name] = blob_event
    for blob_event in latest.values():
        _process_blob(blob_event)


# Timer triggers run on one instance at a time (a blob lease), so scaled-out instances never race.
# Every 6 h at a random-looking minute, so many deployments do not all hit storage at :00.
@app.timer_trigger(arg_name='timer', schedule='0 17 */6 * * *', run_on_startup=False, use_monitor=True)
def checkpoint_cleanup(timer: func.TimerRequest) -> None:
    """Delete checkpoint rows not updated for CHECKPOINT_RETENTION_DAYS. Off the send path: never blocks a read."""
    checkpoint_mgr = _build_checkpoint_manager()
    if checkpoint_mgr:
        checkpoint_mgr.maybe_cleanup_stale()


def _blob_events(message: func.EventHubEvent) -> list[BlobEvent]:
    """Parse one Event Hub message body. Event Grid may send one event or a list."""
    try:
        body = json.loads(message.get_body())
    except ValueError as e:  # bad JSON or bad UTF-8; a retry cannot fix it
        logging.warning(f'Skipping Event Hub message {message.sequence_number}: body is not JSON. Error: {e}')
        return []
    items = body if isinstance(body, list) else [body]
    return [event for event in map(parse_event, items) if event is not None]


def _is_target_blob(blob_event: BlobEvent) -> bool:
    """True only for the target account (blob or dfs host) and container; the read sends our token to the host."""
    host = urlparse(blob_event.blob_url).netloc.lower()
    allowed_hosts = {
        f'{TARGET_STORAGE_ACCOUNT_NAME}.{service}.{STORAGE_ENDPOINT_SUFFIX}'.lower() for service in ('blob', 'dfs')
    }
    container = blob_event.blob_name.partition('/')[0]
    if host in allowed_hosts and container == CONTAINER_NAME:
        return True
    logging.warning(
        f'Skipping {blob_event.blob_url}: not in target account {TARGET_STORAGE_ACCOUNT_NAME!r}, '
        f'container {CONTAINER_NAME!r}'
    )
    return False


# A complete flow-log file ends with ']}'. The saved offset points just before it.
_CLOSING = len(b']}')


def _process_blob(blob_event: BlobEvent):
    """
    Read the new part of one blob and send its records to Cortex. Raises on failure, so the batch is retried.

    Resume by byte offset. The checkpoint holds (offset, records_sent_in_slice, count):
      - offset: just before the closing ']}' at the end of the last complete read. We read only [offset, end).
      - records_sent_in_slice: records of that slice already sent (after a failure or a cut-off tail).
    Each byte is read about once over the file's life, and the whole blob is never in memory.
    """
    name = blob_event.blob_name
    logging.info(f'Processing blob, Name: {name}, Size: {blob_event.content_length} bytes')
    if blob_event.content_length == 0:
        logging.info(f'Blob {name}: received empty content (length=0), skipping')
        return

    # A table error raises (the host retries). Reading from byte 0 instead would re-send the whole file,
    # and Cortex does not remove duplicates.
    checkpoint_mgr = _build_checkpoint_manager()
    offset, skip, count = checkpoint_mgr.get_resume(name) if checkpoint_mgr else (0, 0, 0)
    base_count = max(count - skip, 0)  # records before `offset`

    if offset and blob_event.content_length == offset + _CLOSING:
        logging.info(f'Blob {name}: nothing new after byte {offset} (duplicate event). Skipping.')
        return
    if offset and blob_event.content_length < offset + _CLOSING:
        # An older or replayed event: a later read already went past it. Unless the file shrank: check once.
        try:
            size = blob_size(blob_event.blob_url, _credential)
        except ResourceNotFoundError:
            logging.warning(f'Blob {name}: blob no longer exists, skipping')
            return
        if size >= offset + _CLOSING:
            logging.info(
                f'Blob {name}: older event (size {blob_event.content_length}); '
                f'already read up to byte {offset}. Skipping.'
            )
            return
        logging.warning(f'Blob {name}: blob is {size} bytes, below the saved offset {offset}. Reading from byte 0.')
        offset, skip, base_count = 0, 0, 0

    def progress(at_offset, before):
        # Saved during a long read: a timeout kills the worker, and the retry re-sends at most ~PROGRESS_SAVE_SECONDS.
        return lambda sent: _save(checkpoint_mgr, name, before + sent, blob_event.content_length, at_offset, sent)

    try:
        try:
            result = _stream_and_send_records(blob_event, offset, skip, progress(offset, base_count))
        except BadOffsetError as e:
            if not offset:
                raise
            logging.warning(f'Blob {name}: saved offset {offset} does not fit the blob ({e}). Reading from byte 0.')
            offset, skip, base_count = 0, 0, 0
            result = _stream_and_send_records(blob_event, 0, 0, progress(0, 0))
    except ResourceNotFoundError:
        logging.warning(f'Blob {name}: blob no longer exists, skipping')
        return
    except _SendFailedError as e:
        if e.sent_in_slice > skip:
            _save(
                checkpoint_mgr, name, base_count + e.sent_in_slice, blob_event.content_length, offset, e.sent_in_slice
            )
        logging.error(
            f'Blob {name}: send or read failed. Progress kept: byte {offset}, '
            f'{e.sent_in_slice} record(s) of this slice sent. Error: {e}'
        )
        raise _SendFailedError(str(e), e.sent_in_slice) from None  # short trace: the line above says it all

    seen, sent = result['seen'], result['sent_in_slice']
    if seen == 0 and not result['bad_json']:
        logging.info(f'Blob {name}: no complete record after byte {offset} yet. Skipping until the next append.')
        return
    if result['complete']:
        new_offset, new_skip = result['size'] - _CLOSING, 0
    else:
        # Cut-off tail, or bytes after ']}': read this slice again next time and skip what was sent.
        new_offset, new_skip = offset, sent
        logging.warning(f'Blob {name}: file is not complete at byte {result["size"]}; next read skips {sent} record(s)')
    logging.info(
        f'Blob {name}: sent {sent - skip} new record(s) ({result["tuples_sent"]} flow tuples) from bytes '
        f'{offset}-{result["size"]}; next read from byte {new_offset}'
    )
    if (new_offset, new_skip) != (offset, skip):
        _save(checkpoint_mgr, name, base_count + sent, result['size'], new_offset, new_skip)


def _save(checkpoint_mgr, name: str, count: int, size: int, offset: int, sent_in_slice: int) -> None:
    """Save progress. A failure is logged, not raised: the records are already in Cortex."""
    if checkpoint_mgr is None:
        return
    try:
        checkpoint_mgr.update(name, count, size, byte_offset=offset, records_sent_in_slice=sent_in_slice)
    except Exception as e:
        logging.error(f'Blob {name}: failed to save checkpoint; the next event may re-send these records. Error: {e}')


class _SendFailedError(Exception):
    """Internal: a send to Cortex or the blob read failed. `sent_in_slice` = records of the slice already sent."""

    def __init__(self, message, sent_in_slice: int = 0):
        super().__init__(message)
        self.sent_in_slice = sent_in_slice


# Raised by _iter_denormalized_records / create_vnet_record on a record with missing or wrong fields.
_MALFORMED_RECORD_ERRORS = (KeyError, IndexError, TypeError, ValueError, AttributeError)


def _stream_and_send_records(blob_event: BlobEvent, offset: int, skip: int, on_progress=None) -> dict:
    """
    Stream records from byte `offset` to the end, skip the first `skip`, and send the rest in batches of BATCH_SIZE.
    After a batch is sent, calls on_progress(sent_in_slice) at most once per PROGRESS_SAVE_SECONDS.

    Returns a dict:
      seen          — records parsed in the slice, including the skipped ones
      sent_in_slice — records whose tuples were all sent, including the skipped ones
      tuples_sent   — flow tuples sent in this call
      complete      — the whole slice was read and the file ends with ']}'
      size          — blob size at this read
    A cut-off tail (partial JSON) is normal with append-level reads: it ends the slice. It is not an error.

    Raises:
      BadOffsetError        — `offset` does not fit the blob (re-created); nothing was sent
      ResourceNotFoundError — the blob is gone (from open)
      _SendFailedError      — a send or a read failed; `.sent_in_slice` says how far we got
    """
    # Streams in SDK chunks; the whole blob is never in memory.
    stream = open_blob_stream(blob_event.blob_url, _credential, offset)
    seen = tuples_sent = 0
    sent = skip  # the skipped records were sent by an earlier run
    unsent_done = 0  # finished records whose last tuples are still in `batch`
    batch: list = []
    bad_json = False
    json_error = None
    last_progress = time.monotonic()
    try:
        try:
            for record in ijson.items(stream, 'records.item'):
                seen += 1
                if seen <= skip:
                    continue  # ijson cannot skip without parsing; the dict is dropped at once
                try:
                    for denormalized in _iter_denormalized_records(record):
                        batch.append(denormalized)
                        if len(batch) >= BATCH_SIZE:
                            compress_and_send(batch)
                            tuples_sent += len(batch)
                            batch = []
                            sent += unsent_done
                            unsent_done = 0
                            if (
                                on_progress
                                and sent > skip
                                and time.monotonic() - last_progress >= PROGRESS_SAVE_SECONDS
                            ):
                                on_progress(sent)
                                last_progress = time.monotonic()
                except _MALFORMED_RECORD_ERRORS as e:
                    # Bad data never gets better on retry: skip the rest of this record, keep the file going.
                    logging.warning(f'Blob {blob_event.blob_name}: skipping malformed record #{seen}: {e!r}')
                if batch:
                    unsent_done += 1
                else:
                    sent += 1  # all its tuples are already sent
                del record
        except ijson.JSONError as e:
            json_error = e
        while stream.read(DRAIN_READ_BYTES):  # read to the end, so `complete` can check the last bytes
            pass
        if json_error:
            bad_json = stream.complete  # a file that ends with ']}' was not cut off: the JSON itself is bad
            if bad_json:  # a retry reads the same bytes; without moving on, the rest of the file is never sent
                logging.warning(
                    f'Blob {blob_event.blob_name}: the file is complete but does not parse after record #{seen} '
                    f'({json_error}). The rest of bytes {offset}-{stream.size} is skipped; the next append is read.'
                )
            else:
                logging.warning(f'Blob {blob_event.blob_name}: JSON ends early after {seen} record(s): {json_error}')
        if batch:
            compress_and_send(batch)
            tuples_sent += len(batch)
            sent += unsent_done
        return {
            'seen': seen,
            'sent_in_slice': sent,
            'tuples_sent': tuples_sent,
            'complete': stream.complete,
            'bad_json': bad_json,
            'size': stream.size,
        }
    except BadOffsetError:
        raise
    except Exception as e:
        # A send, the blob read, or anything else: keep the progress, retry. An append during the read is
        # resumed in blob_reader; a 412 gets here only if the read passed the old ']}' or the blob got smaller.
        raise _SendFailedError(str(e), sent) from e
    finally:
        stream.close()


def _build_checkpoint_manager() -> CheckpointManager | None:
    """None only when no checkpoint table is set (local runs). A table error raises."""
    if not (CHECKPOINT_TABLE_URL or CHECKPOINT_CONNECTION):
        logging.warning(
            'CHECKPOINT_TABLE_URL is not set; processing all records without checkpoint. '
            'Set CHECKPOINT_TABLE_URL to enable deduplication.'
        )
        return None
    return get_checkpoint_manager(
        table_name=CHECKPOINT_TABLE_NAME,
        retention_days=CHECKPOINT_RETENTION_DAYS,
        table_url=CHECKPOINT_TABLE_URL,
        credential=_credential,
        connection_string=CHECKPOINT_CONNECTION,
    )


def _iter_denormalized_records(record):
    """
    Yield denormalized records for one top-level `records[i]` entry.

    Generator (instead of returning a list) to avoid materializing all flow
    tuples of a single record in memory before they are appended to the batch.
    """
    for outer_flow in record['flowRecords']['flows']:
        for inner_flow in outer_flow['flowGroups']:
            for flow_tuple in inner_flow['flowTuples']:
                yield create_vnet_record(record, inner_flow, flow_tuple)


def serialize_in_batches(objects, max_batch_size=CORTEX_MAX_PAYLOAD_SIZE_BYTES):
    b = BytesIO()

    for obj in objects:
        json_line = json.dumps(obj)
        json_line_bytes = json_line.encode('utf-8') + b'\n'

        if b.tell() + len(json_line_bytes) > max_batch_size:
            batch = b.getvalue()
            yield batch
            b = BytesIO()

        b.write(json_line_bytes)

    if b.tell() > 0:
        batch = b.getvalue()
        yield batch

    b.close()


def compress_and_send(data):
    """
    Compress the given list of denormalized records (split into payload-sized
    sub-batches if needed) and POST each compressed payload to Cortex.

    Raises _SendFailedError if any sub-batch ultimately fails after retries.
    """
    try:
        for batch in serialize_in_batches(data):
            _send_payload(batch)
    except _SendFailedError:
        raise
    except Exception as e:
        logging.error(f'Error during payload compression: {e}')
        raise _SendFailedError(str(e)) from e


def _send_payload(raw: bytes) -> None:
    """Send one NDJSON payload. Errors that only this payload has must not block the partition forever:
    413 → split in half and send each half; 400 with a JSON body (bad payload) → log and skip it.
    Every other error (auth, 5xx, 429, timeouts) fails the same for all data, so it raises and the host retries."""
    try:
        retry_max(http_send, HTTP_MAX_RETRIES, RETRY_INTERVAL, gzip.compress(raw))
    except _PayloadError as e:
        lines = raw.splitlines(keepends=True)
        if e.status == 413 and len(lines) > 1:
            logging.warning(f'Cortex answered 413 for {len(lines)} rows; sending them in two halves')
            _send_payload(b''.join(lines[: len(lines) // 2]))
            _send_payload(b''.join(lines[len(lines) // 2 :]))
            return
        logging.error(f'Cortex rejected {len(lines)} row(s); they are skipped. {e}')


def http_send(data):
    headers = {
        'Content-Type': 'application/json',
        'Content-Encoding': 'gzip',
        'Authorization': f'Bearer {CORTEX_ACCESS_TOKEN}',
    }

    # (connect, read) seconds. Without it requests waits forever, and the function limit is 12 h.
    response = requests.post(
        CORTEX_HTTP_ENDPOINT, data=data, headers=headers, timeout=(CORTEX_CONNECT_TIMEOUT, CORTEX_READ_TIMEOUT)
    )
    logging.info(f'Got response: {response.status_code}')
    if response.status_code == 413:
        raise _PayloadError(413, 'payload too large')
    if response.status_code == 400:
        try:  # payload errors come as JSON {error, correlation_id, ...}; header errors are plain text (all data)
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict) and 'error' in body:
            raise _PayloadError(400, f'{body.get("error")} (correlation_id={body.get("correlation_id")})')
    if response.status_code in NON_RETRYABLE_STATUS_CODES:
        raise NonRetryableError(
            f'Non-retryable error from Cortex HTTP collector. '
            f'Status code: {response.status_code}. Check CORTEX_ACCESS_TOKEN configuration.'
        )
    if response.status_code != 200:
        raise Exception(f'Failed to send logs to Cortex HTTP collector. Status code: {response.status_code}')


def retry_max(func, max_retries, interval, *args, **kwargs):
    num_retries = 0
    while num_retries < max_retries:
        try:
            func(*args, **kwargs)
            return
        except _PayloadError:
            raise  # the same payload gets the same answer: no point retrying it
        except NonRetryableError as e:
            # Surface as a send failure so the streaming loop bubbles it up and
            # the checkpoint is not advanced.
            raise _SendFailedError(str(e)) from e
        except Exception as e:
            num_retries += 1
            if num_retries == max_retries:
                # The caller logs one ERROR line for the blob; this message goes into it.
                raise _SendFailedError(f'{e} (after {max_retries} attempt(s))') from e
            logging.info(f'Attempt #{num_retries}/{max_retries} failed: {e}. Retrying in {interval} ms.')
            time.sleep(interval / 1000)


def create_vnet_record(record, inner_flow, flow_tuple):
    tuple_parts = flow_tuple.split(',')
    version = record['flowLogVersion']

    denormalized = {
        'time': record['time'],
        'category': record['category'],
        'operationName': record['operationName'],
        'resourceId': record['flowLogResourceID'],
        'version': float(version),
        'nsgRuleName': inner_flow['rule'],
        'mac': record['macAddress'],
        'startTime': int(tuple_parts[0]),
        'sourceAddress': tuple_parts[1],
        'destinationAddress': tuple_parts[2],
        'sourcePort': tuple_parts[3],
        'destinationPort': tuple_parts[4],
        'transportProtocol': tuple_parts[5],
        'deviceDirection': tuple_parts[6],
        'deviceAction': tuple_parts[7],
    }

    if version >= 2:
        flow_state = tuple_parts[8]
        denormalized['flowState'] = flow_state

        if flow_state != 'B':
            denormalized['packetsStoD'] = '0' if tuple_parts[9] == '' else tuple_parts[9]
            denormalized['bytesStoD'] = '0' if tuple_parts[10] == '' else tuple_parts[10]
            denormalized['packetsDtoS'] = '0' if tuple_parts[11] == '' else tuple_parts[11]
            denormalized['bytesDtoS'] = '0' if tuple_parts[12] == '' else tuple_parts[12]

    return denormalized
