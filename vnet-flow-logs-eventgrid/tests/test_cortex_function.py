"""
E2E tests for vnet-flow-logs cortex_function.
Tests invoke main() with real vnet flow log blob content and verify all records arrive correctly.
"""

import copy
import gzip
import json
import logging
import os
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import quote

import azure.functions as func
import pytest
import requests
from azure.core.exceptions import ResourceModifiedError, ResourceNotFoundError

# Add parent directory to path to import cortex_function
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from datetime import UTC

TARGET_ACCOUNT = 'acct'
TARGET_CONTAINER = 'insights-logs-flowlogflowevent'
TARGET_ENV = {
    'TARGET_STORAGE_ACCOUNT_NAME': TARGET_ACCOUNT,
    'STORAGE_ENDPOINT_SUFFIX': 'core.windows.net',
    'CONTAINER_NAME': TARGET_CONTAINER,
}


def blob_created(
    name,
    length,
    host=f'{TARGET_ACCOUNT}.blob.core.windows.net',
    event_type='Microsoft.Storage.BlobCreated',
    container=TARGET_CONTAINER,
):
    """One Event Grid BlobCreated event, shaped like the real ones in tests/data/event_*.json."""
    path = name if name.startswith(f'{container}/') else f'{container}/{name}'
    return {
        'id': f'id-{name}',
        'eventType': event_type,
        'subject': f'/blobServices/default/containers/{path}',
        'data': {'api': 'PutBlockList', 'url': f'https://{host}/{quote(path)}', 'contentLength': length},
    }


def hub_message(body) -> func.EventHubEvent:
    return func.EventHubEvent(body=body if isinstance(body, bytes) else json.dumps(body).encode())


DATA = Path(__file__).parent / 'data'


def fake_stream(data: bytes, offset: int = 0, chunk: int = 64 * 1024, fail_after_chunks: int | None = None):
    """Serve data[offset:] like the SDK, through the real BlobStream (so the comma/prefix/offset logic is real)."""
    from blob_reader import BadOffsetError, BlobStream

    if offset and offset >= len(data):
        raise BadOffsetError(f'offset {offset} is past the end of the blob')  # Azure: 416

    def chunks():
        for n, i in enumerate(range(offset, len(data), chunk)):
            if n == fail_after_chunks:
                raise ResourceModifiedError('412 ConditionNotMet: the blob was appended during the read')
            yield data[i : i + chunk]

    return BlobStream(chunks(), offset, len(data))


class MemoryCheckpoints:
    """In-memory CheckpointManager with the same get_resume/update contract. rows[name] = (offset, skip, count)."""

    def __init__(self):
        self.rows, self.updates = {}, []

    def get_resume(self, name):
        return self.rows.get(name, (0, 0, 0))

    def update(self, name, processed_count, blob_size, byte_offset=0, records_sent_in_slice=0):
        self.updates.append((name, processed_count, blob_size, byte_offset, records_sent_in_slice))
        self.rows[name] = (byte_offset, records_sent_in_slice, processed_count)


def main(blob):
    """Run the Event Hub trigger for one blob: one BlobCreated message, blob bytes served by a fake reader."""
    import function_app

    data = blob.read()
    with (
        patch('function_app.open_blob_stream', side_effect=lambda url, cred, offset=0: fake_stream(data, offset)),
        patch('function_app.blob_size', side_effect=lambda url, cred: len(data)),
    ):
        function_app.vnet_flow_log_trigger([hub_message(blob_created(blob.name, blob.length))])


# Sample vnet flow log data (version 2 format)
SAMPLE_VNET_FLOW_LOG_V2 = {
    'records': [
        {
            'time': '2024-01-15T10:00:00.0000000Z',
            'category': 'FlowLogFlowEvent',
            'operationName': 'FlowLogFlowEvent',
            'flowLogResourceID': '/subscriptions/sub-id/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet1',
            'macAddress': '00-0D-3A-1B-2C-3D',
            'flowLogVersion': 2,
            'flowRecords': {
                'flows': [
                    {
                        'flowGroups': [
                            {
                                'rule': 'DefaultRule_AllowInternetOutBound',
                                'flowTuples': [
                                    '1705315200,10.0.0.4,20.30.40.50,54321,443,T,O,A,C,10,1500,5,750',
                                    '1705315201,10.0.0.5,20.30.40.51,54322,443,T,O,A,C,20,3000,10,1500',
                                ],
                            },
                            {
                                'rule': 'UserRule_DenyAll',
                                'flowTuples': ['1705315202,10.0.0.6,20.30.40.52,54323,80,T,I,D,B,,,,,'],
                            },
                        ]
                    }
                ]
            },
        },
        {
            'time': '2024-01-15T10:01:00.0000000Z',
            'category': 'FlowLogFlowEvent',
            'operationName': 'FlowLogFlowEvent',
            'flowLogResourceID': '/subscriptions/sub-id/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet2',
            'macAddress': '00-0D-3A-4E-5F-6A',
            'flowLogVersion': 2,
            'flowRecords': {
                'flows': [
                    {
                        'flowGroups': [
                            {
                                'rule': 'CustomRule_AllowHTTPS',
                                'flowTuples': ['1705315260,10.0.1.10,20.30.40.60,12345,443,T,O,A,C,100,10000,50,5000'],
                            }
                        ]
                    }
                ]
            },
        },
    ]
}

# Sample vnet flow log data (version 1 format - no flow state)
SAMPLE_VNET_FLOW_LOG_V1 = {
    'records': [
        {
            'time': '2024-01-15T09:00:00.0000000Z',
            'category': 'FlowLogFlowEvent',
            'operationName': 'FlowLogFlowEvent',
            'flowLogResourceID': '/subscriptions/sub-id/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-old',
            'macAddress': '00-0D-3A-7B-8C-9D',
            'flowLogVersion': 1,
            'flowRecords': {
                'flows': [
                    {
                        'flowGroups': [
                            {
                                'rule': 'DefaultRule',
                                'flowTuples': ['1705311600,10.0.2.20,20.30.40.70,9999,22,T,I,A'],
                            }
                        ]
                    }
                ]
            },
        }
    ]
}


class MockInputStream:
    """Mock azure.functions.InputStream for testing"""

    def __init__(self, content: str, name: str = 'test-blob.json', length: int = None):
        self.content = content
        self.name = name
        self.length = length if length is not None else len(content.encode('utf-8'))

    def read(self):
        return self.content.encode('utf-8')


def decompress_and_parse_payload(compressed_data):
    """Helper to decompress gzipped payload and parse JSON lines"""
    decompressed = gzip.decompress(compressed_data)
    lines = decompressed.decode('utf-8').strip().split('\n')
    return [json.loads(line) for line in lines if line]


def sent_rows(captured):
    return [row for req in captured for row in decompress_and_parse_payload(req['data'])]


def rows_of(records):
    import function_app

    return [row for rec in records for row in function_app._iter_denormalized_records(rec)]


def compact(records) -> bytes:
    """A PT1H.json the way Network Watcher writes it: one line, no spaces."""
    return json.dumps({'records': records}, separators=(',', ':')).encode()


def appended(base: bytes, records) -> bytes:
    """`base` with `records` appended the way Network Watcher appends: drop ']}', add ',{...}' per record, close."""
    new = b''.join(b',' + json.dumps(r, separators=(',', ':')).encode() for r in records)
    return base[:-2] + new + b']}'


@pytest.fixture(autouse=True)
def mock_env():
    """Set up environment variables for testing"""
    with patch.dict(
        os.environ,
        {
            'CORTEX_HTTP_ENDPOINT': 'https://test-endpoint.example.com/api/logs',
            'CORTEX_ACCESS_TOKEN': 'test-token-12345',
            'MAX_PAYLOAD_SIZE': '10000000',
            'HTTP_MAX_RETRIES': '3',
            'RETRY_INTERVAL': '100',
            **TARGET_ENV,
        },
    ):
        # Reload the module to pick up new env vars
        import importlib

        import function_app

        importlib.reload(function_app)
        yield
        # Reload again to restore original state
        importlib.reload(function_app)


@pytest.fixture
def captured_requests():
    """Fixture to capture HTTP requests made during test"""
    requests = []

    def mock_post(url, data=None, headers=None, **_):
        response = Mock()
        response.status_code = 200
        requests.append({'url': url, 'data': data, 'headers': headers})
        return response

    with patch('function_app.requests.post', side_effect=mock_post):
        yield requests


class TestCortexFunctionE2E:
    """End-to-end tests for the cortex_function module"""

    def test_process_vnet_flow_log_v2_all_records_received(self, mock_env, captured_requests):
        """Test that all records from a v2 vnet flow log are correctly processed and sent"""
        # Arrange
        blob_content = json.dumps(SAMPLE_VNET_FLOW_LOG_V2)
        mock_blob = MockInputStream(blob_content, 'vnet-flow-v2.json')

        # Act
        main(mock_blob)

        # Assert - verify HTTP requests were made
        assert len(captured_requests) > 0, 'No HTTP requests were made'

        # Decompress and parse all received records
        all_received_records = []
        for req in captured_requests:
            assert req['headers']['Content-Type'] == 'application/json'
            assert req['headers']['Content-Encoding'] == 'gzip'
            assert req['headers']['Authorization'] == 'Bearer test-token-12345'

            records = decompress_and_parse_payload(req['data'])
            all_received_records.extend(records)

        # Expected: 4 denormalized records (2 + 1 from first record, 1 from second record)
        assert len(all_received_records) == 4, f'Expected 4 records, got {len(all_received_records)}'

        # Verify first record details
        record1 = all_received_records[0]
        assert record1['time'] == '2024-01-15T10:00:00.0000000Z'
        assert record1['version'] == 2.0
        assert record1['nsgRuleName'] == 'DefaultRule_AllowInternetOutBound'
        assert record1['sourceAddress'] == '10.0.0.4'
        assert record1['destinationAddress'] == '20.30.40.50'
        assert record1['sourcePort'] == '54321'
        assert record1['destinationPort'] == '443'
        assert record1['transportProtocol'] == 'T'
        assert record1['deviceDirection'] == 'O'
        assert record1['deviceAction'] == 'A'
        assert record1['flowState'] == 'C'
        assert record1['packetsStoD'] == '10'
        assert record1['bytesStoD'] == '1500'
        assert record1['packetsDtoS'] == '5'
        assert record1['bytesDtoS'] == '750'

        # Verify third record (blocked flow with flowState=B)
        record3 = all_received_records[2]
        assert record3['nsgRuleName'] == 'UserRule_DenyAll'
        assert record3['deviceAction'] == 'D'
        assert record3['flowState'] == 'B'
        # When flowState is "B", packet/byte counts should not be present
        assert 'packetsStoD' not in record3
        assert 'bytesStoD' not in record3

    def test_process_vnet_flow_log_v1_format(self, mock_env, captured_requests):
        """Test that v1 format (without flow state) is correctly processed"""
        # Arrange
        blob_content = json.dumps(SAMPLE_VNET_FLOW_LOG_V1)
        mock_blob = MockInputStream(blob_content, 'vnet-flow-v1.json')

        # Act
        main(mock_blob)

        # Assert
        assert len(captured_requests) > 0

        all_received_records = []
        for req in captured_requests:
            records = decompress_and_parse_payload(req['data'])
            all_received_records.extend(records)

        assert len(all_received_records) == 1

        record = all_received_records[0]
        assert record['version'] == 1.0
        assert record['sourceAddress'] == '10.0.2.20'
        assert record['destinationPort'] == '22'
        # v1 format should not have flowState or packet/byte counts
        assert 'flowState' not in record
        assert 'packetsStoD' not in record

    def test_empty_blob_no_requests(self, mock_env, captured_requests):
        """Test that empty blob content doesn't send any requests"""
        # Arrange
        mock_blob = MockInputStream('', 'empty.json', length=0)

        # Act
        main(mock_blob)

        # Assert
        assert len(captured_requests) == 0, 'No requests should be sent for empty blob'

    def test_whitespace_only_blob_no_requests(self, mock_env, captured_requests):
        """Test that whitespace-only blob doesn't send any requests"""
        # Arrange
        mock_blob = MockInputStream('   \n\t  ', 'whitespace.json')

        # Act
        main(mock_blob)

        # Assert
        assert len(captured_requests) == 0, 'No requests should be sent for whitespace-only blob'

    def test_partial_json_no_requests(self, mock_env, captured_requests):
        """Test that partial/invalid JSON is handled gracefully (no requests sent)"""
        # Arrange
        mock_blob = MockInputStream('{"records": [{"incomplete":', 'partial.json')

        # Act
        main(mock_blob)

        # Assert - partial JSON should be skipped, no requests sent
        assert len(captured_requests) == 0, 'No requests should be sent for invalid JSON'

    def test_empty_records_array_no_requests(self, mock_env, captured_requests):
        """Test that blob with empty records array doesn't send requests"""
        # Arrange
        blob_content = json.dumps({'records': []})
        mock_blob = MockInputStream(blob_content, 'empty-records.json')

        # Act
        main(mock_blob)

        # Assert
        assert len(captured_requests) == 0, 'No requests should be sent for empty records'

    def test_missing_endpoint_raises_so_events_wait_in_the_hub(self, captured_requests, mock_env):
        """Returning would ack and drop every event. Raising keeps them in the hub until the setting is fixed."""
        with patch.dict(os.environ, {'CORTEX_ACCESS_TOKEN': 'test-token', **TARGET_ENV}, clear=True):
            import importlib

            import function_app

            importlib.reload(function_app)
            with pytest.raises(RuntimeError, match='CORTEX_HTTP_ENDPOINT'):
                main(MockInputStream(json.dumps(SAMPLE_VNET_FLOW_LOG_V2), 'test.json'))
        assert captured_requests == []

    def test_missing_token_raises_so_events_wait_in_the_hub(self, captured_requests, mock_env):
        with patch.dict(os.environ, {'CORTEX_HTTP_ENDPOINT': 'https://test.example.com', **TARGET_ENV}, clear=True):
            import importlib

            import function_app

            importlib.reload(function_app)
            with pytest.raises(RuntimeError, match='CORTEX_ACCESS_TOKEN'):
                main(MockInputStream(json.dumps(SAMPLE_VNET_FLOW_LOG_V2), 'test.json'))
        assert captured_requests == []

    def test_large_payload_batching(self, captured_requests):
        """Test that large payloads are split into multiple batches"""
        # Arrange - create a large dataset
        large_dataset = {
            'records': [
                {
                    'time': f'2024-01-15T10:{i:02d}:00.0000000Z',
                    'category': 'FlowLogFlowEvent',
                    'operationName': 'FlowLogFlowEvent',
                    'flowLogResourceID': f'/subscriptions/sub-id/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet{i}',
                    'macAddress': f'00-0D-3A-{i:02X}-{i:02X}-{i:02X}',
                    'flowLogVersion': 2,
                    'flowRecords': {
                        'flows': [
                            {
                                'flowGroups': [
                                    {
                                        'rule': f'Rule{i}',
                                        'flowTuples': [
                                            f'170531{5200 + i},10.0.0.{i},20.30.40.{i},{50000 + i},443,T,O,A,C,{i * 10},{i * 1000},{i * 5},{i * 500}'
                                            for _ in range(10)  # 10 tuples per record
                                        ],
                                    }
                                ]
                            }
                        ]
                    },
                }
                for i in range(100)  # 100 records with 10 tuples each = 1000 total denormalized records
            ]
        }

        # Set a small max payload size to force batching
        with patch.dict(
            os.environ,
            {
                'CORTEX_HTTP_ENDPOINT': 'https://test-endpoint.example.com/api/logs',
                'CORTEX_ACCESS_TOKEN': 'test-token-12345',
                'MAX_PAYLOAD_SIZE': '5000',
                'HTTP_MAX_RETRIES': '3',
                'RETRY_INTERVAL': '100',
            },
        ):
            import importlib

            import function_app

            importlib.reload(function_app)

            blob_content = json.dumps(large_dataset)
            mock_blob = MockInputStream(blob_content, 'large.json')

            # Act
            main(mock_blob)

        # Assert - should have multiple batches
        assert len(captured_requests) > 1, 'Large payload should be split into multiple batches'

        # Verify all records were sent
        all_received_records = []
        for req in captured_requests:
            records = decompress_and_parse_payload(req['data'])
            all_received_records.extend(records)

        assert len(all_received_records) == 1000, f'Expected 1000 records, got {len(all_received_records)}'


class TestLargeFileProcessing:
    """Test processing of large files to verify memory optimization and correctness"""

    def generate_deterministic_large_file(self, num_records=25, tuples_per_record=8000):
        """
        Generate a deterministic large test file (always same size/content).
        Creates a file of approximately 15 MB.

        Args:
            num_records: Number of top-level records (default: 25)
            tuples_per_record: Flow tuples per record (default: 8000)

        Returns:
            Tuple of (json_content_string, expected_total_tuples)
        """
        records = []
        total_tuples = 0

        for record_idx in range(num_records):
            flow_tuples = []
            for tuple_idx in range(tuples_per_record):
                global_idx = record_idx * tuples_per_record + tuple_idx
                total_tuples += 1

                # Deterministic values based on index
                timestamp = 1705315200 + global_idx
                src_ip = f'10.{(global_idx // 65536) % 256}.{(global_idx // 256) % 256}.{global_idx % 256}'
                dst_ip = f'20.{(global_idx // 65536) % 256}.{(global_idx // 256) % 256}.{global_idx % 256}'
                src_port = 50000 + (global_idx % 15000)
                dst_port = 443 if global_idx % 3 == 0 else (80 if global_idx % 3 == 1 else 22)
                protocol = 'T' if global_idx % 2 == 0 else 'U'
                direction = 'O' if global_idx % 2 == 0 else 'I'
                action = 'A' if global_idx % 10 != 0 else 'D'

                # 90% continuing flows, 10% blocked
                if global_idx % 10 == 0:
                    # Blocked flow (flowState=B)
                    flow_tuple = (
                        f'{timestamp},{src_ip},{dst_ip},{src_port},{dst_port},{protocol},{direction},{action},B,,,,,'
                    )
                else:
                    # Continuing flow (flowState=C)
                    packets_stod = (global_idx % 1000) + 10
                    bytes_stod = packets_stod * 1500
                    packets_dtos = (global_idx % 500) + 5
                    bytes_dtos = packets_dtos * 1500
                    flow_tuple = f'{timestamp},{src_ip},{dst_ip},{src_port},{dst_port},{protocol},{direction},{action},C,{packets_stod},{bytes_stod},{packets_dtos},{bytes_dtos}'

                flow_tuples.append(flow_tuple)

            record = {
                'time': f'2024-01-15T{(10 + record_idx // 60) % 24:02d}:{record_idx % 60:02d}:00.0000000Z',
                'category': 'FlowLogFlowEvent',
                'operationName': 'FlowLogFlowEvent',
                'flowLogResourceID': f'/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/virtualNetworks/vnet-prod-{record_idx % 100}',
                'macAddress': f'00-0D-3A-{record_idx % 256:02X}-{(record_idx // 256) % 256:02X}-{(record_idx // 65536) % 256:02X}',
                'flowLogVersion': 2,
                'flowRecords': {
                    'flows': [{'flowGroups': [{'rule': f'SecurityRule_{record_idx % 50}', 'flowTuples': flow_tuples}]}]
                },
            }
            records.append(record)

        data = {'records': records}
        return json.dumps(data), total_tuples

    def test_large_file_processing_with_batching(self, mock_env, captured_requests, capsys):
        """
        Test processing of a large file (30+ MB) to verify:
        1. All records are processed correctly
        2. Batching works as expected
        3. Memory optimization is effective
        4. HTTP requests are made appropriately
        """
        import time
        import tracemalloc

        print('\n' + '=' * 80)
        print('LARGE FILE PROCESSING TEST')
        print('=' * 80)

        # Generate deterministic large file (30+ MB)
        start_gen = time.time()
        print('\n📝 Generating test file...')
        json_content, expected_total_tuples = self.generate_deterministic_large_file(
            num_records=25, tuples_per_record=8000
        )
        gen_time = time.time() - start_gen

        file_size_bytes = len(json_content.encode('utf-8'))
        file_size_mb = file_size_bytes / (1024 * 1024)

        print('   Records: 25')
        print('   Tuples per record: 8,000')
        print(f'   Total flow tuples: {expected_total_tuples:,}')
        print(f'   File size: {file_size_mb:.2f} MB ({file_size_bytes:,} bytes)')
        print(f'   Generation time: {gen_time:.2f}s')

        # Set batch size for testing
        with patch.dict(
            os.environ,
            {
                'CORTEX_HTTP_ENDPOINT': 'https://test-endpoint.example.com/api/logs',
                'CORTEX_ACCESS_TOKEN': 'test-token-12345',
                'MAX_PAYLOAD_SIZE': '10000000',  # 10MB
                'HTTP_MAX_RETRIES': '3',
                'RETRY_INTERVAL': '100',
                'BATCH_SIZE': '1000',  # Process 1000 records at a time
            },
        ):
            import importlib

            import function_app

            importlib.reload(function_app)

            # Create mock blob
            mock_blob = MockInputStream(json_content, 'large_PT1H.json')

            # Start memory tracking (after test file generation)
            tracemalloc.start()

            # Process the file
            print('\n🔄 Processing file...')
            start_process = time.time()

            main(mock_blob)

            process_time = time.time() - start_process

            # Get peak memory usage
            current_mem, peak_mem = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            peak_mem_mb = peak_mem / (1024 * 1024)
            memory_overhead_ratio = peak_mem / file_size_bytes

            print(f'   Processing time: {process_time:.2f}s')
            print(f'   Throughput: {expected_total_tuples / process_time:,.0f} records/sec')
            print(f'   Peak memory: {peak_mem_mb:.2f} MB')
            print(f'   Memory overhead: {memory_overhead_ratio:.2f}x file size')

        # Verify results
        print('\n✅ Verifying results...')

        # Check that HTTP requests were made
        assert len(captured_requests) > 0, 'No HTTP requests were made'
        print(f'   HTTP requests sent: {len(captured_requests)}')

        # Decompress and parse all received records
        all_received_records = []
        total_bytes_sent = 0

        for req in captured_requests:
            # Verify headers
            assert req['headers']['Content-Type'] == 'application/json'
            assert req['headers']['Content-Encoding'] == 'gzip'
            assert req['headers']['Authorization'] == 'Bearer test-token-12345'

            # Decompress and parse
            records = decompress_and_parse_payload(req['data'])
            all_received_records.extend(records)
            total_bytes_sent += len(req['data'])

        # Verify record count
        print(f'   Total records received: {len(all_received_records):,}')
        print(f'   Expected records: {expected_total_tuples:,}')
        assert len(all_received_records) == expected_total_tuples, (
            f'Expected {expected_total_tuples} records, got {len(all_received_records)}'
        )

        # Verify data integrity - check first, middle, and last records
        print('\n🔍 Verifying data integrity...')

        # First record (index 0)
        first_record = all_received_records[0]
        assert first_record['sourceAddress'] == '10.0.0.0'
        assert first_record['destinationAddress'] == '20.0.0.0'
        assert first_record['version'] == 2.0
        assert first_record['flowState'] == 'B'  # First record is blocked (index 0 % 10 == 0)
        print('   ✓ First record validated')

        # Middle record (index 50000)
        middle_record = all_received_records[50000]
        expected_src_ip = f'10.{(50000 // 65536) % 256}.{(50000 // 256) % 256}.{50000 % 256}'
        assert middle_record['sourceAddress'] == expected_src_ip
        assert middle_record['version'] == 2.0
        print('   ✓ Middle record validated (index 50000)')

        # Last record
        last_record = all_received_records[-1]
        last_idx = expected_total_tuples - 1
        expected_last_src_ip = f'10.{(last_idx // 65536) % 256}.{(last_idx // 256) % 256}.{last_idx % 256}'
        assert last_record['sourceAddress'] == expected_last_src_ip
        print(f'   ✓ Last record validated (index {last_idx})')

        # Verify blocked vs continuing flows ratio
        blocked_count = sum(1 for r in all_received_records if r.get('flowState') == 'B')
        continuing_count = sum(1 for r in all_received_records if r.get('flowState') == 'C')
        print('\n📊 Flow state distribution:')
        print(f'   Blocked flows (B): {blocked_count:,} ({blocked_count / len(all_received_records) * 100:.1f}%)')
        print(
            f'   Continuing flows (C): {continuing_count:,} ({continuing_count / len(all_received_records) * 100:.1f}%)'
        )

        # Should be approximately 10% blocked, 90% continuing
        assert abs(blocked_count / len(all_received_records) - 0.1) < 0.01, 'Blocked flow ratio should be ~10%'

        # Compression stats
        compression_ratio = file_size_bytes / total_bytes_sent if total_bytes_sent > 0 else 0
        print('\n📦 Compression stats:')
        print(f'   Original size: {file_size_mb:.2f} MB')
        print(f'   Compressed sent: {total_bytes_sent / (1024 * 1024):.2f} MB')
        print(f'   Compression ratio: {compression_ratio:.2f}x')

        # Batching efficiency
        expected_batches = (expected_total_tuples + 999) // 1000  # Ceiling division
        print('\n🔢 Batching efficiency:')
        print('   Batch size: 1,000 records')
        print(f'   Expected batches: ~{expected_batches}')
        print(f'   Actual HTTP requests: {len(captured_requests)}')
        print(f'   Records per request: {len(all_received_records) / len(captured_requests):.1f}')

        print('\n' + '=' * 80)
        print('✅ LARGE FILE PROCESSING TEST PASSED')
        print('=' * 80 + '\n')


class TestCheckpointManager:
    """Unit tests for the CheckpointManager class in checkpoint.py"""

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _make_manager(self, mock_table_client, retention_days=2):
        """Build a CheckpointManager with a fully mocked Azure Table client."""
        import sys
        import types

        # Stub out azure.data.tables so no real network calls are made
        azure_stub = types.ModuleType('azure')
        azure_data_stub = types.ModuleType('azure.data')
        azure_data_tables_stub = types.ModuleType('azure.data.tables')
        azure_core_stub = types.ModuleType('azure.core')
        azure_core_exc_stub = types.ModuleType('azure.core.exceptions')

        class _ResourceNotFoundError(Exception):
            pass

        class _ResourceExistsError(Exception):
            pass

        azure_core_exc_stub.ResourceNotFoundError = _ResourceNotFoundError
        azure_core_exc_stub.ResourceExistsError = _ResourceExistsError
        azure_data_tables_stub.UpdateMode = Mock(REPLACE='REPLACE')

        mock_service_client = Mock()
        mock_service_client.get_table_client.return_value = mock_table_client
        mock_service_client.create_table = Mock()

        azure_data_tables_stub.TableServiceClient = Mock(from_connection_string=Mock(return_value=mock_service_client))

        sys.modules.setdefault('azure', azure_stub)
        sys.modules['azure.data'] = azure_data_stub
        sys.modules['azure.data.tables'] = azure_data_tables_stub
        sys.modules['azure.core'] = azure_core_stub
        sys.modules['azure.core.exceptions'] = azure_core_exc_stub

        # Force reimport with stubs in place
        if 'checkpoint' in sys.modules:
            del sys.modules['checkpoint']

        from checkpoint import CheckpointManager

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_name = 'vnetflowcheckpoints'
        mgr._retention_days = retention_days
        mgr._client = mock_service_client
        mgr._table_client = mock_table_client
        return mgr, _ResourceNotFoundError, _ResourceExistsError

    # ------------------------------------------------------------------
    # _make_row_key / key scheme
    # ------------------------------------------------------------------

    def test_row_key_is_stable(self):
        """Same blob name always produces the same RowKey (sha256 of full path)."""
        from checkpoint import CheckpointManager

        blob_name = 'insights-logs-flowlogflowevent/resourceId=sub/y=2024/m=01/d=15/h=10/m=00/PT1H.json'
        mgr = CheckpointManager.__new__(CheckpointManager)

        rk1 = mgr._make_row_key(blob_name)
        rk2 = mgr._make_row_key(blob_name)

        assert rk1 == rk2
        assert len(rk1) == 64  # sha256 hex digest length

    def test_row_key_different_blobs_produce_different_keys(self):
        """Different blob paths produce different RowKeys."""
        from checkpoint import CheckpointManager

        mgr = CheckpointManager.__new__(CheckpointManager)

        blob_a = 'container/y=2024/m=01/d=15/h=10/m=00/PT1H.json'
        blob_b = 'container/y=2024/m=01/d=15/h=11/m=00/PT1H.json'

        assert mgr._make_row_key(blob_a) != mgr._make_row_key(blob_b)

    def test_partition_key_is_constant(self):
        """All blobs share the same PartitionKey ('checkpoints') for a flat table."""
        from checkpoint import CheckpointManager

        assert CheckpointManager.PARTITION_KEY == 'checkpoints'

    def test_update_stores_blob_name_field(self):
        """update() stores the original blob_name in the row for human readability."""

        from checkpoint import CheckpointManager

        mock_tc = Mock()
        mock_tc.upsert_entity = Mock()

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc
        mgr._retention_days = 2
        # Simulate a recent cleanup so the interval guard suppresses cleanup in this test

        blob_name = 'container/y=2024/m=01/d=15/h=10/m=00/PT1H.json'
        mgr.update(blob_name, 5, 1000)

        entity = mock_tc.upsert_entity.call_args.kwargs['entity']
        assert entity['blob_name'] == blob_name
        assert entity['PartitionKey'] == 'checkpoints'
        assert len(entity['RowKey']) == 64  # sha256 hex digest

    # ------------------------------------------------------------------
    # get()
    # ------------------------------------------------------------------

    def test_get_returns_zero_for_missing_key(self):
        """No row in table → get() returns 0."""
        from azure.core.exceptions import ResourceNotFoundError
        from checkpoint import CheckpointManager

        mock_tc = Mock()
        mock_tc.get_entity = Mock(side_effect=ResourceNotFoundError())

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc

        result = mgr.get('container/y=2024/m=01/d=15/h=10/m=00/PT1H.json')
        assert result == 0

    def test_get_returns_stored_count(self):
        """Row exists → get() returns processed_record_count."""
        from checkpoint import CheckpointManager

        mock_tc = Mock()
        mock_tc.get_entity = Mock(return_value={'processed_record_count': 42})

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc

        result = mgr.get('container/y=2024/m=01/d=15/h=10/m=00/PT1H.json')
        assert result == 42

    # ------------------------------------------------------------------
    # update()
    # ------------------------------------------------------------------

    def test_update_creates_row_with_correct_fields(self):
        """update() upserts a row with processed_record_count, blob_size_at_last_run, last_updated."""

        from checkpoint import CheckpointManager

        mock_tc = Mock()
        mock_tc.upsert_entity = Mock()

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc
        mgr._retention_days = 2
        # Simulate a recent cleanup so the interval guard suppresses cleanup in this test

        mgr.update('container/y=2024/m=01/d=15/h=10/m=00/PT1H.json', 10, 5000)

        mock_tc.upsert_entity.assert_called_once()
        entity = mock_tc.upsert_entity.call_args.kwargs['entity']
        assert entity['processed_record_count'] == 10
        assert entity['blob_size_at_last_run'].value == 5000  # stored as Int64 (multi-GB files)
        assert 'last_updated' in entity
        assert entity['PartitionKey'] == 'checkpoints'
        assert len(entity['RowKey']) == 64  # sha256 hex digest of full blob path

    def test_update_overwrites_existing_row(self):
        """Calling update() twice overwrites the previous value."""

        from checkpoint import CheckpointManager

        upserted = []
        mock_tc = Mock()
        mock_tc.upsert_entity = Mock(side_effect=lambda entity, mode: upserted.append(entity))

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc
        mgr._retention_days = 2
        # Simulate a recent cleanup so the interval guard suppresses cleanup in this test

        blob = 'container/y=2024/m=01/d=15/h=10/m=00/PT1H.json'
        mgr.update(blob, 5, 1000)
        mgr.update(blob, 10, 2000)

        assert len(upserted) == 2
        assert upserted[-1]['processed_record_count'] == 10

    # ------------------------------------------------------------------
    # maybe_cleanup_stale()
    # ------------------------------------------------------------------

    def test_update_never_runs_cleanup(self):
        """Review: cleanup inside update() ran during the 60 s progress save and blocked the stream."""
        from checkpoint import CheckpointManager

        mock_tc = Mock()
        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc
        mgr._retention_days = 2
        with patch.object(mgr, 'maybe_cleanup_stale') as mock_cleanup:
            for i in range(100):
                mgr.update('container/PT1H.json', i, 1000)
        mock_cleanup.assert_not_called()
        mock_tc.query_entities.assert_not_called()
        assert mock_tc.upsert_entity.call_count == 100

    def test_cleanup_timer_runs_cleanup_with_the_retention_setting(self):
        import function_app

        mgr = Mock()
        with patch('function_app._build_checkpoint_manager', return_value=mgr):
            function_app.checkpoint_cleanup(Mock())
        mgr.maybe_cleanup_stale.assert_called_once_with()

    def test_cleanup_timer_without_checkpoint_connection_does_nothing(self):
        import function_app

        with patch('function_app._build_checkpoint_manager', return_value=None):
            function_app.checkpoint_cleanup(Mock())  # must not raise

    def test_cleanup_timer_is_registered_and_not_on_startup(self):
        import function_app

        fn = next(f for f in function_app.app.get_functions() if f.get_function_name() == 'checkpoint_cleanup')
        binding = fn.get_bindings_dict()['bindings'][0]
        assert binding['type'] == 'timerTrigger'
        assert binding['schedule'] == '0 17 */6 * * *'
        assert binding.get('runOnStartup') in (False, None)

    def test_cleanup_uses_server_side_odata_filter(self):
        """maybe_cleanup_stale() passes an OData filter to query_entities()."""
        from datetime import datetime, timedelta
        from unittest.mock import patch

        from checkpoint import CheckpointManager

        now = datetime(2024, 1, 15, 12, 0, 0, tzinfo=UTC)
        cutoff = now - timedelta(days=2)
        # Filter must use 'Z' suffix (not '+00:00') for correct OData lexicographic comparison
        expected_cutoff_iso = cutoff.strftime('%Y-%m-%dT%H:%M:%S.%f') + 'Z'
        expected_filter = f"last_updated lt '{expected_cutoff_iso}'"

        mock_tc = Mock()
        mock_tc.query_entities = Mock(return_value=[])
        mock_tc.submit_transaction = Mock()

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc

        with patch('checkpoint.datetime') as mock_dt:
            mock_dt.now.return_value = now
            mock_dt.side_effect = lambda *a, **kw: datetime(*a, **kw)
            mgr.maybe_cleanup_stale(retention_days=2)

        # Verify the OData filter was passed to query_entities (list_entities ignores filters)
        mock_tc.query_entities.assert_called_once_with(
            expected_filter, select=['PartitionKey', 'RowKey'], results_per_page=100
        )
        mock_tc.list_entities.assert_not_called()

    def test_last_updated_stored_with_z_suffix(self):
        """
        Regression test: last_updated must be stored with 'Z' suffix (not '+00:00').

        Azure Table Storage OData filters use lexicographic string comparison.
        The '+' character (ASCII 43) sorts before digits (ASCII 48-57), so a
        timestamp like '2026-03-19T00:47:22+00:00' compares as less-than any
        cutoff with the same format — causing fresh rows to appear stale and be
        deleted immediately.

        Using 'Z' suffix (ASCII 90, sorts after all digits) ensures correct
        chronological ordering via lexicographic comparison.
        """

        from checkpoint import CheckpointManager

        mock_tc = Mock()
        mock_tc.upsert_entity = Mock()

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc
        mgr._retention_days = 30
        # Simulate a recent cleanup so the interval guard suppresses cleanup in this test

        mgr.update('container/y=2024/m=01/d=15/h=10/m=00/PT1H.json', 5, 1000)

        entity = mock_tc.upsert_entity.call_args.kwargs['entity']
        last_updated = entity['last_updated']

        # Must end with 'Z', not '+00:00'
        assert last_updated.endswith('Z'), (
            f"last_updated must use 'Z' suffix for correct OData lexicographic comparison, got: {last_updated!r}"
        )
        assert '+00:00' not in last_updated, (
            f"last_updated must not contain '+00:00' — it causes OData string comparison "
            f'to incorrectly treat fresh rows as stale. Got: {last_updated!r}'
        )

    def test_odata_cutoff_uses_z_suffix(self):
        """
        Regression test: OData filter cutoff must use 'Z' suffix (not '+00:00').

        Ensures the cutoff string in maybe_cleanup_stale() uses the same 'Z' format
        as last_updated, so lexicographic comparison correctly identifies stale rows.
        """
        from datetime import datetime
        from unittest.mock import patch

        from checkpoint import CheckpointManager

        now = datetime(2024, 1, 15, 12, 0, 0, tzinfo=UTC)

        mock_tc = Mock()
        mock_tc.query_entities = Mock(return_value=[])

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc

        with patch('checkpoint.datetime') as mock_dt:
            mock_dt.now.return_value = now
            mock_dt.side_effect = lambda *a, **kw: datetime(*a, **kw)
            mgr.maybe_cleanup_stale(retention_days=30)

        odata_filter = mock_tc.query_entities.call_args.args[0]

        # Extract the cutoff timestamp from the filter string
        # Format: "last_updated lt '2024-01-15T12:00:00.000000Z'"
        cutoff_str = odata_filter.split("'")[1]

        assert cutoff_str.endswith('Z'), (
            f"OData cutoff must use 'Z' suffix for correct lexicographic comparison, got: {cutoff_str!r}"
        )
        assert '+00:00' not in cutoff_str, f"OData cutoff must not contain '+00:00'. Got: {cutoff_str!r}"

    def test_fresh_row_not_deleted_within_retention_window(self):
        """
        Regression test: a row written moments ago must NOT be deleted by cleanup,
        even when cleanup runs immediately after (e.g. at hour 0, 6, 12, 18).

        This was the production bug: '+00:00' suffix caused fresh rows to compare
        as lexicographically less-than the cutoff, triggering immediate deletion.
        """
        from datetime import datetime, timedelta
        from unittest.mock import patch

        from checkpoint import CheckpointManager

        now = datetime(2024, 1, 15, 0, 0, 0, tzinfo=UTC)  # midnight — cleanup hour
        fresh_ts = now.strftime('%Y-%m-%dT%H:%M:%S.%f') + 'Z'  # just written

        # Simulate: server returns the fresh row (as if OData filter was broken)
        # With the fix, the server-side filter should exclude it — so query_entities returns []
        mock_tc = Mock()
        mock_tc.query_entities = Mock(return_value=[])  # correct: fresh row excluded server-side
        mock_tc.submit_transaction = Mock()

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc

        with patch('checkpoint.datetime') as mock_dt:
            mock_dt.now.return_value = now
            mock_dt.side_effect = lambda *a, **kw: datetime(*a, **kw)
            mgr.maybe_cleanup_stale(retention_days=30)

        # The OData filter cutoff must be 30 days ago, not now
        odata_filter = mock_tc.query_entities.call_args.args[0]
        cutoff_str = odata_filter.split("'")[1]
        expected_cutoff = (now - timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%S.%f') + 'Z'

        assert cutoff_str == expected_cutoff, f'Cutoff should be 30 days ago ({expected_cutoff!r}), got {cutoff_str!r}'
        # Fresh row timestamp must sort AFTER the cutoff (i.e. not be deleted)
        assert fresh_ts > cutoff_str, (
            f'Fresh row timestamp {fresh_ts!r} must be lexicographically greater than '
            f'cutoff {cutoff_str!r} — otherwise it would be incorrectly deleted'
        )
        # No deletions should occur
        mock_tc.submit_transaction.assert_not_called()

    def test_cleanup_deletes_stale_rows(self):
        """maybe_cleanup_stale() batch-deletes rows returned by the server-side filter."""
        from datetime import datetime, timedelta
        from unittest.mock import patch

        from checkpoint import CheckpointManager

        now = datetime(2024, 1, 15, 12, 0, 0, tzinfo=UTC)
        stale_ts = (now - timedelta(days=3)).isoformat()

        # Server-side filter already excludes fresh rows — only stale rows returned
        stale_entity = {'PartitionKey': 'checkpoints', 'RowKey': 'abc123', 'last_updated': stale_ts}

        mock_tc = Mock()
        mock_tc.query_entities = Mock(return_value=[stale_entity])
        mock_tc.submit_transaction = Mock()

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc

        with patch('checkpoint.datetime') as mock_dt:
            mock_dt.now.return_value = now
            mock_dt.side_effect = lambda *a, **kw: datetime(*a, **kw)
            mgr.maybe_cleanup_stale(retention_days=2)

        mock_tc.submit_transaction.assert_called_once()
        ops = mock_tc.submit_transaction.call_args[0][0]
        assert len(ops) == 1
        assert ops[0][1]['last_updated'] == stale_ts

    def test_cleanup_preserves_fresh_rows(self):
        """
        maybe_cleanup_stale() does not delete rows within the retention window.
        Since filtering is now server-side via OData, the mock simulates the server
        correctly excluding fresh rows — query_entities returns an empty list.
        """
        from datetime import datetime
        from unittest.mock import patch

        from checkpoint import CheckpointManager

        now = datetime(2024, 1, 15, 12, 0, 0, tzinfo=UTC)

        mock_tc = Mock()
        # Server-side OData filter excludes fresh rows — nothing returned
        mock_tc.query_entities = Mock(return_value=[])
        mock_tc.submit_transaction = Mock()

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc

        with patch('checkpoint.datetime') as mock_dt:
            mock_dt.now.return_value = now
            mock_dt.side_effect = lambda *a, **kw: datetime(*a, **kw)
            mgr.maybe_cleanup_stale(retention_days=2)

        mock_tc.submit_transaction.assert_not_called()

    def test_cleanup_swallows_404_on_already_deleted_row(self):
        """maybe_cleanup_stale() does not raise when a batch delete returns 404.

        A 404 inside a batch reaches us as TableTransactionError, not ResourceNotFoundError (as on a real table).
        """
        from datetime import datetime, timedelta
        from unittest.mock import patch

        from azure.data.tables import TableTransactionError
        from checkpoint import CheckpointManager

        now = datetime(2024, 1, 15, 12, 0, 0, tzinfo=UTC)
        stale_ts = (now - timedelta(days=5)).isoformat()
        stale_entity = {'PartitionKey': 'pk1', 'RowKey': 'PT1H.json', 'last_updated': stale_ts}

        mock_tc = Mock()
        mock_tc.query_entities = Mock(return_value=[stale_entity])
        mock_tc.submit_transaction = Mock(
            side_effect=TableTransactionError(message='0:The specified resource does not exist.')
        )

        mgr = CheckpointManager.__new__(CheckpointManager)
        mgr._table_client = mock_tc

        with patch('checkpoint.datetime') as mock_dt:
            mock_dt.now.return_value = now
            mock_dt.side_effect = lambda *a, **kw: datetime(*a, **kw)
            # Should not raise
            mgr.maybe_cleanup_stale(retention_days=2)


class TestCheckpointBehavior:
    """Integration tests for checkpoint logic wired into main()."""

    BLOB_NAME = 'insights-logs-flowlogflowevent/resourceId=sub/y=2024/m=01/d=15/h=10/m=00/PT1H.json'

    def _make_blob(self, data: dict, name: str = None) -> MockInputStream:
        content = json.dumps(data)
        return MockInputStream(content, name or self.BLOB_NAME)

    # ------------------------------------------------------------------
    # Fixtures
    # ------------------------------------------------------------------

    @pytest.fixture
    def mock_checkpoint_mgr(self):
        """Return a Mock CheckpointManager and patch it into cortex_function."""
        mgr = Mock()
        mgr.get_resume = Mock(return_value=(0, 0, 0))  # (byte offset, records sent in slice, record count)
        mgr.update = Mock()
        with patch('function_app._build_checkpoint_manager', return_value=mgr):
            yield mgr

    # ------------------------------------------------------------------
    # Tests
    # ------------------------------------------------------------------

    def _saved_complete(self, blob, count=2):
        """The update() call after a complete read: offset just before the closing ']}', skip 0."""
        return ((self.BLOB_NAME, count, blob.length), {'byte_offset': blob.length - 2, 'records_sent_in_slice': 0})

    def test_no_checkpoint_processes_all_records(self, mock_env, captured_requests, mock_checkpoint_mgr):
        """No checkpoint → all records processed and checkpoint written."""
        mock_checkpoint_mgr.get_resume.return_value = (0, 0, 0)
        blob = self._make_blob(SAMPLE_VNET_FLOW_LOG_V2)

        main(blob)

        assert len(captured_requests) > 0
        all_records = []
        for req in captured_requests:
            all_records.extend(decompress_and_parse_payload(req['data']))
        assert len(all_records) == 4  # 2+1+1 tuples from SAMPLE_VNET_FLOW_LOG_V2

        mock_checkpoint_mgr.update.assert_called_once_with(
            *self._saved_complete(blob)[0], **self._saved_complete(blob)[1]
        )

    def test_checkpoint_skips_already_processed_records(self, mock_env, captured_requests, mock_checkpoint_mgr):
        """1 record of the slice at offset 0 already sent → only records[1:] are processed."""
        mock_checkpoint_mgr.get_resume.return_value = (0, 1, 1)  # first record already done

        blob = self._make_blob(SAMPLE_VNET_FLOW_LOG_V2)
        main(blob)

        assert len(captured_requests) > 0
        all_records = []
        for req in captured_requests:
            all_records.extend(decompress_and_parse_payload(req['data']))

        # Only the second top-level record (1 tuple) should be processed
        assert len(all_records) == 1
        assert all_records[0]['resourceId'].endswith('vnet2')

    def test_checkpoint_updated_after_success(self, mock_env, captured_requests, mock_checkpoint_mgr):
        """After successful processing, count = old + new, the offset moves to the end, skip resets to 0."""
        mock_checkpoint_mgr.get_resume.return_value = (0, 1, 1)  # 1 already processed

        blob = self._make_blob(SAMPLE_VNET_FLOW_LOG_V2)
        main(blob)

        # 2 total records in blob, 1 already processed → new = 1 → updated count = 2
        mock_checkpoint_mgr.update.assert_called_once_with(
            *self._saved_complete(blob)[0], **self._saved_complete(blob)[1]
        )

    def test_failed_send_logs_one_error_line_with_the_status_and_progress(self, mock_env, mock_checkpoint_mgr, caplog):
        """One ERROR line per failed blob, not one per attempt: a 42 h outage wrote ~15,500 warning/error lines."""
        import function_app

        blob = self._make_blob(SAMPLE_VNET_FLOW_LOG_V2)
        with (
            patch('function_app.requests.post', return_value=Mock(status_code=503)),
            patch('function_app.time.sleep'),
            caplog.at_level('INFO'),
            pytest.raises(function_app._SendFailedError),
        ):
            main(blob)

        loud = [r for r in caplog.records if r.levelno >= 30]  # WARNING and up
        assert len(loud) == 1, [r.getMessage() for r in loud]
        msg = loud[0].getMessage()
        assert loud[0].levelname == 'ERROR'
        assert '503' in msg and f'{function_app.HTTP_MAX_RETRIES} attempt' in msg and 'byte 0' in msg
        attempts = [r for r in caplog.records if 'Attempt #' in r.getMessage()]
        assert len(attempts) == function_app.HTTP_MAX_RETRIES - 1  # still there, at INFO, for debugging
        assert all(r.levelname == 'INFO' for r in attempts)

    def test_checkpoint_not_updated_on_send_failure(self, mock_env, mock_checkpoint_mgr):
        """HTTP send failure → checkpoint is NOT updated, and the trigger raises so the retry policy runs."""
        import function_app

        mock_checkpoint_mgr.get_resume.return_value = (0, 0, 0)

        blob = self._make_blob(SAMPLE_VNET_FLOW_LOG_V2)

        with patch('function_app.requests.post') as mock_post:
            mock_post.return_value = Mock(status_code=500)
            with pytest.raises(function_app._SendFailedError):
                main(blob)

        mock_checkpoint_mgr.update.assert_not_called()

    def test_no_new_records_sends_nothing_and_moves_the_offset(self, mock_env, captured_requests, mock_checkpoint_mgr):
        """All records of the slice already sent → no HTTP calls; the offset moves to the end with no send."""
        mock_checkpoint_mgr.get_resume.return_value = (0, 2, 2)  # both records already processed

        blob = self._make_blob(SAMPLE_VNET_FLOW_LOG_V2)
        main(blob)

        assert len(captured_requests) == 0
        mock_checkpoint_mgr.update.assert_called_once_with(
            *self._saved_complete(blob)[0], **self._saved_complete(blob)[1]
        )

    def test_checkpoint_reset_on_blob_shrink(self, mock_env, captured_requests, mock_checkpoint_mgr):
        """Saved offset past the end of the blob (re-created smaller) → reset to 0, process all."""
        mock_checkpoint_mgr.get_resume.return_value = (10**6, 0, 999)  # from a previous, larger blob

        blob = self._make_blob(SAMPLE_VNET_FLOW_LOG_V2)
        main(blob)

        # All 4 tuples should be processed (reset to 0)
        all_records = []
        for req in captured_requests:
            all_records.extend(decompress_and_parse_payload(req['data']))
        assert len(all_records) == 4

        # Checkpoint updated with full count (0 + 2 = 2 top-level records)
        mock_checkpoint_mgr.update.assert_called_once_with(
            *self._saved_complete(blob)[0], **self._saved_complete(blob)[1]
        )

    def test_checkpoint_read_error_raises_and_sends_nothing(self, mock_env, captured_requests, mock_checkpoint_mgr):
        """Table error on get_resume() → raise, so the host retries. Reading from byte 0 would re-send the file."""
        mock_checkpoint_mgr.get_resume.side_effect = Exception('Table Storage unavailable')

        with pytest.raises(Exception, match='Table Storage unavailable'):
            main(self._make_blob(SAMPLE_VNET_FLOW_LOG_V2))
        assert captured_requests == []

    def test_checkpoint_storage_unavailable_on_update_does_not_raise(
        self, mock_env, captured_requests, mock_checkpoint_mgr
    ):
        """Table Storage error on update() → logs error, does not raise, records still sent."""
        mock_checkpoint_mgr.get_resume.return_value = (0, 0, 0)
        mock_checkpoint_mgr.update.side_effect = Exception('Table Storage unavailable')

        blob = self._make_blob(SAMPLE_VNET_FLOW_LOG_V2)
        # Should not raise
        main(blob)

        # Records were still sent despite checkpoint update failure
        assert len(captured_requests) > 0

    def test_no_checkpoint_connection_env_var_processes_all_records(self, captured_requests):
        """CHECKPOINT_CONNECTION not set → processes all records (degraded mode)."""
        with patch.dict(
            os.environ,
            {
                'CORTEX_HTTP_ENDPOINT': 'https://test-endpoint.example.com/api/logs',
                'CORTEX_ACCESS_TOKEN': 'test-token-12345',
                'HTTP_MAX_RETRIES': '1',
                'RETRY_INTERVAL': '0',
                **TARGET_ENV,
            },
            clear=True,
        ):
            import importlib

            import function_app

            importlib.reload(function_app)

            blob = self._make_blob(SAMPLE_VNET_FLOW_LOG_V2)
            main(blob)

        all_records = []
        for req in captured_requests:
            all_records.extend(decompress_and_parse_payload(req['data']))
        assert len(all_records) == 4

    def test_partial_batch_failure_saves_the_records_already_sent(self, mock_env, mock_checkpoint_mgr):
        """
        Send failure after record 1 → save records_sent_in_slice=1 with the offset unchanged, and raise.
        The retry then skips record 1, so Cortex gets each record once.

        Do not reload function_app here: a reload removes the fixture's patch, so "update not called"
        would always be true.
        """
        import function_app

        mock_checkpoint_mgr.get_resume.return_value = (0, 0, 0)

        # Build a dataset that produces exactly 3 flow tuples across 3 top-level records
        data = {
            'records': [
                {
                    'time': '2024-01-15T10:00:00.0000000Z',
                    'category': 'FlowLogFlowEvent',
                    'operationName': 'FlowLogFlowEvent',
                    'flowLogResourceID': '/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet1',
                    'macAddress': '00-0D-3A-1B-2C-3D',
                    'flowLogVersion': 1,
                    'flowRecords': {
                        'flows': [
                            {
                                'flowGroups': [
                                    {'rule': 'Rule1', 'flowTuples': ['1705315200,10.0.0.1,20.0.0.1,1000,443,T,O,A']}
                                ]
                            }
                        ]
                    },
                },
                {
                    'time': '2024-01-15T10:01:00.0000000Z',
                    'category': 'FlowLogFlowEvent',
                    'operationName': 'FlowLogFlowEvent',
                    'flowLogResourceID': '/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet2',
                    'macAddress': '00-0D-3A-1B-2C-3E',
                    'flowLogVersion': 1,
                    'flowRecords': {
                        'flows': [
                            {
                                'flowGroups': [
                                    {'rule': 'Rule2', 'flowTuples': ['1705315201,10.0.0.2,20.0.0.2,1001,443,T,O,A']}
                                ]
                            }
                        ]
                    },
                },
            ]
        }

        blob = self._make_blob(data)

        call_count = 0

        def fail_on_second_call(url, data=None, headers=None, **_):
            nonlocal call_count
            call_count += 1
            return Mock(status_code=200 if call_count == 1 else 500)  # first send succeeds, the rest fail

        with (
            patch.object(function_app, 'BATCH_SIZE', 1),  # one HTTP call per flow tuple
            patch.object(function_app, 'HTTP_MAX_RETRIES', 1),
            patch('function_app.requests.post', side_effect=fail_on_second_call),
            pytest.raises(function_app._SendFailedError),
        ):
            main(blob)

        # Record 1 reached Cortex, so the replay must skip it. The offset stays at 0 (the read was not complete).
        mock_checkpoint_mgr.update.assert_called_once_with(
            self.BLOB_NAME, 1, blob.length, byte_offset=0, records_sent_in_slice=1
        )

    def test_checkpoint_manager_init_failure_raises_and_sends_nothing(self, mock_env, captured_requests):
        """Table error while creating the manager → raise. Going on without one would re-send every file, every event."""
        import function_app

        with (
            patch('function_app.get_checkpoint_manager', side_effect=Exception('503 Service Unavailable')),
            patch.object(function_app, 'CHECKPOINT_CONNECTION', 'UseDevelopmentStorage=true'),
            pytest.raises(Exception, match='503 Service Unavailable'),
        ):
            main(self._make_blob(SAMPLE_VNET_FLOW_LOG_V2))
        assert captured_requests == []


class TestEventHubTrigger:
    """Event Hub binding, message shapes, URL guard, batch order and replay."""

    V2 = json.dumps(SAMPLE_VNET_FLOW_LOG_V2).encode()

    @pytest.fixture
    def blobs(self):
        """Fake reader: blob URL -> bytes. Records the URLs read, in order."""
        store, reads = {}, []

        def fake_open(url, credential, offset=0):
            reads.append(url)
            return fake_stream(store[url], offset)

        with (
            patch('function_app.open_blob_stream', side_effect=fake_open),
            patch('function_app.blob_size', side_effect=lambda url, c: len(store[url])),
        ):
            yield store, reads

    @staticmethod
    def _run(*bodies):
        import function_app

        function_app.vnet_flow_log_trigger([hub_message(b) for b in bodies])

    def _put(self, store, name, data=None):
        event = blob_created(name, len(data or self.V2))
        store[event['data']['url']] = data or self.V2
        return event

    def test_binding_matches_the_arm_template_and_the_retry_policy(self):
        import function_app

        fn = next(f for f in function_app.app.get_functions() if f.get_function_name() == 'vnet_flow_log_trigger')
        binding = fn.get_bindings_dict()['bindings'][0]
        assert binding['type'] == 'eventHubTrigger'
        # Fixed names, not '%SETTING%': only our template creates this hub, and a missing setting stops the trigger.
        assert binding['eventHubName'] == 'vnet-flow-events'
        assert binding['connection'] == 'EventHubConnection'  # + __fullyQualifiedNamespace in the template
        assert binding['consumerGroup'] == 'cortex-function'
        assert str(binding['cardinality'].value) == 'many'
        retry = fn.get_setting('retry_policy').get_dict_repr()
        # -1 = retry until it works. A limit drops the event after the last retry, and a file is only read
        # again on its next write, so the end of a finished file would never be sent after a long outage.
        # 10 min cap: about 1,000 runs per stuck partition per week instead of about 5,000.
        assert {k: retry[k] for k in ('strategy', 'max_retry_count', 'minimum_interval', 'maximum_interval')} == {
            'strategy': 'exponential_backoff',
            'max_retry_count': '-1',
            'minimum_interval': '00:00:10',
            'maximum_interval': '00:10:00',
        }
        # The default is 30 min; one read of ~350 MB takes longer, and a timeout kills the worker mid-file.
        assert json.loads((Path(__file__).parent.parent / 'host.json').read_text())['functionTimeout'] == '12:00:00'

    def test_bad_number_setting_does_not_stop_the_app(self, caplog):
        # Before: int('abc') raised at import, so the host could not load any function (the timer too).
        import importlib

        import function_app

        try:
            with (
                patch.dict(os.environ, {'BATCH_SIZE': 'abc', 'CORTEX_READ_TIMEOUT': ''}),
                caplog.at_level(logging.WARNING),
            ):
                importlib.reload(function_app)
            assert function_app.BATCH_SIZE == 1000
            assert function_app.CORTEX_READ_TIMEOUT == 120
            assert 'BATCH_SIZE' in caplog.text and 'CORTEX_READ_TIMEOUT' in caplog.text
        finally:
            importlib.reload(function_app)

    @pytest.mark.parametrize(
        ('settings', 'expected', 'warned'),
        [
            # Seen on Azure: RETRY_MAX_COUNT=abc -> the worker's int() fails at indexing and no function loads.
            (
                {'RETRY_MAX_COUNT': 'abc', 'RETRY_MIN_INTERVAL': '10s', 'RETRY_MAX_INTERVAL': ''},
                ('-1', '00:00:10', '00:10:00'),
                ['RETRY_MAX_COUNT', 'RETRY_MIN_INTERVAL', 'RETRY_MAX_INTERVAL'],
            ),
            (
                {'RETRY_MAX_COUNT': '1.5', 'RETRY_MIN_INTERVAL': '00:61:00'},
                ('-1', '00:00:10', '00:10:00'),
                ['RETRY_MAX_COUNT', 'RETRY_MIN_INTERVAL'],
            ),
            (  # min above max: both go back to the defaults
                {'RETRY_MIN_INTERVAL': '00:20:00'},
                ('-1', '00:00:10', '00:10:00'),
                ['RETRY_MIN_INTERVAL', 'RETRY_MAX_INTERVAL'],
            ),
            (  # 24 h or more is not HH:MM:SS
                {'RETRY_MAX_INTERVAL': '1.00:00:00'},
                ('-1', '00:00:10', '00:10:00'),
                ['RETRY_MAX_INTERVAL'],
            ),
            (
                {'RETRY_MAX_COUNT': ' 5 ', 'RETRY_MIN_INTERVAL': '00:00:30', 'RETRY_MAX_INTERVAL': '01:00:00'},
                ('5', '00:00:30', '01:00:00'),
                [],
            ),
        ],
    )
    def test_bad_retry_setting_warns_and_uses_the_default(self, caplog, settings, expected, warned):
        import importlib

        import function_app

        try:
            with patch.dict(os.environ, settings), caplog.at_level(logging.WARNING):
                importlib.reload(function_app)
            fn = next(f for f in function_app.app.get_functions() if f.get_function_name() == 'vnet_flow_log_trigger')
            retry = fn.get_setting('retry_policy').get_dict_repr()
            assert (retry['max_retry_count'], retry['minimum_interval'], retry['maximum_interval']) == expected
            int(retry['max_retry_count'])  # the Functions worker does this at indexing
            for name in ('RETRY_MAX_COUNT', 'RETRY_MIN_INTERVAL', 'RETRY_MAX_INTERVAL'):
                assert (name in caplog.text) == (name in warned)
        finally:
            importlib.reload(function_app)

    def test_sdk_request_logs_are_off_but_sdk_warnings_stay(self):
        # Seen in App Insights: SDK request/response lines were ~60% of all traces.
        import function_app  # noqa: F401 - the import sets the level

        sdk = logging.getLogger('azure.core.pipeline.policies.http_logging_policy')
        assert not sdk.isEnabledFor(logging.INFO)
        assert sdk.isEnabledFor(logging.WARNING)

    def test_hung_cortex_send_times_out_and_is_retried(self):
        """requests waits forever by default. With a 12 h function limit, one hung send would hold the partition."""
        import function_app

        ok = Mock(status_code=200)
        with (
            patch('function_app.requests.post', side_effect=[requests.exceptions.ReadTimeout(), ok]) as post,
            patch.object(function_app, 'RETRY_INTERVAL', 0),
        ):
            function_app.compress_and_send([{'a': 1}])
        assert post.call_count == 2
        connect, read = post.call_args.kwargs['timeout']
        assert 0 < connect <= 30 and 0 < read <= 300

    def test_message_with_one_event_object(self, captured_requests, blobs):
        store, reads = blobs
        self._run(self._put(store, 'a/PT1H.json'))
        assert len(reads) == 1
        assert sum(len(decompress_and_parse_payload(r['data'])) for r in captured_requests) == 4

    def test_message_with_a_list_of_events_reads_each_in_order(self, captured_requests, blobs):
        store, reads = blobs
        events = [self._put(store, f'{n}/PT1H.json') for n in ('a', 'b', 'c')]
        self._run(events)
        assert reads == [e['data']['url'] for e in events]
        assert sum(len(decompress_and_parse_payload(r['data'])) for r in captured_requests) == 12

    def test_batch_of_messages_is_read_in_order(self, captured_requests, blobs):
        store, reads = blobs
        events = [self._put(store, f'{n}/PT1H.json') for n in ('a', 'b')]
        self._run(*events)
        assert reads == [e['data']['url'] for e in events]

    @pytest.mark.parametrize('body', [b'not json', b'\xff\xfe', b'', b'42', b'null', b'[]'])
    def test_bad_or_empty_body_is_skipped_and_the_rest_of_the_batch_runs(self, captured_requests, blobs, body):
        store, reads = blobs
        good = self._put(store, 'a/PT1H.json')
        self._run(body, good)
        assert reads == [good['data']['url']]

    def test_other_event_types_are_skipped(self, captured_requests, blobs):
        store, reads = blobs
        deleted = blob_created('a/PT1H.json', 10, event_type='Microsoft.Storage.BlobDeleted')
        self._run(deleted)
        assert reads == []
        assert captured_requests == []

    def test_foreign_account_is_never_read(self, captured_requests, blobs, caplog):
        _, reads = blobs
        self._run(blob_created('a/PT1H.json', 10, host='evil.blob.core.windows.net'))
        assert reads == []  # our managed-identity token never goes to another host
        assert 'not in target account' in caplog.text

    @pytest.mark.parametrize(
        'host',
        ['acct.blob.core.windows.net.evil.com', 'xacct.blob.core.windows.net', 'acct.queue.core.windows.net'],
    )
    def test_look_alike_hosts_are_never_read(self, captured_requests, blobs, host):
        _, reads = blobs
        self._run(blob_created('a/PT1H.json', 10, host=host))
        assert reads == []

    def test_foreign_container_is_never_read(self, captured_requests, blobs):
        _, reads = blobs
        self._run(blob_created('a/PT1H.json', 10, container='other-container'))
        assert reads == []

    @pytest.mark.parametrize('host', ['acct.dfs.core.windows.net', 'ACCT.Blob.Core.Windows.Net'])
    def test_dfs_host_and_host_case_are_accepted(self, captured_requests, blobs, host):
        store, reads = blobs
        event = blob_created('a/PT1H.json', len(self.V2), host=host)
        store[event['data']['url']] = self.V2
        self._run(event)
        assert reads == [event['data']['url']]

    def test_blob_name_with_space_is_the_decoded_checkpoint_key(self, captured_requests, blobs):
        store, _ = blobs
        mgr = Mock(get_resume=Mock(return_value=(0, 0, 0)))
        with patch('function_app._build_checkpoint_manager', return_value=mgr):
            self._run(self._put(store, 'a b/PT1H.json'))
        mgr.update.assert_called_once_with(
            f'{TARGET_CONTAINER}/a b/PT1H.json', 2, len(self.V2), byte_offset=len(self.V2) - 2, records_sent_in_slice=0
        )

    def test_zero_length_event_is_not_read(self, captured_requests, blobs):
        _, reads = blobs
        self._run(blob_created('a/PT1H.json', 0))
        assert reads == []

    @pytest.mark.parametrize('missing', ['TARGET_STORAGE_ACCOUNT_NAME', 'CONTAINER_NAME'])
    def test_missing_target_config_raises_and_reads_nothing(self, captured_requests, blobs, missing):
        import importlib

        import function_app

        store, reads = blobs
        event = self._put(store, 'a/PT1H.json')
        with patch.dict(os.environ, {missing: ''}):
            importlib.reload(function_app)
            with (
                patch('function_app.open_blob_stream', side_effect=AssertionError('must not read')),
                pytest.raises(RuntimeError, match=missing),
            ):
                function_app.vnet_flow_log_trigger([hub_message(event)])
        assert captured_requests == []

    @pytest.mark.parametrize(
        'break_record',
        [
            lambda r: r.pop('flowRecords'),  # KeyError
            lambda r: r['flowRecords']['flows'][0]['flowGroups'][0].update(flowTuples=['1,2']),  # IndexError
            lambda r: r['flowRecords']['flows'][0]['flowGroups'][0].update(
                flowTuples=['x,a,b,c,d,T,O,A']
            ),  # ValueError
            lambda r: r.update(flowLogVersion='2'),  # TypeError on version >= 2
            lambda r: r.update(flowRecords=None),  # TypeError
        ],
        ids=['missing-key', 'short-tuple', 'bad-int', 'version-is-string', 'null-field'],
    )
    def test_malformed_record_is_skipped_and_the_rest_of_the_batch_runs(
        self, captured_requests, blobs, caplog, break_record
    ):
        """A bad record never gets better on retry, so it must not fail the batch (retries never end)."""
        bad_record, good_record = copy.deepcopy(SAMPLE_VNET_FLOW_LOG_V2['records'])
        break_record(bad_record)
        store, reads = blobs
        poison = self._put(store, 'bad/PT1H.json', json.dumps({'records': [bad_record, good_record]}).encode())
        good = self._put(store, 'a/PT1H.json')

        self._run(poison, good)  # must not raise

        assert reads == [poison['data']['url'], good['data']['url']]
        assert sum(len(decompress_and_parse_payload(r['data'])) for r in captured_requests) == 1 + 4
        assert 'skipping malformed record #1' in caplog.text

    def test_blob_read_error_raises_so_the_batch_is_retried(self, captured_requests):
        with (
            patch('function_app.open_blob_stream', side_effect=PermissionError('403 role not applied yet')),
            pytest.raises(PermissionError),
        ):
            self._run(blob_created('a/PT1H.json', 10))

    def test_failure_mid_batch_raises_and_replay_does_not_resend_finished_events(self, blobs):
        """The host replays the WHOLE batch. Event 1 saved its checkpoint, so the replay sends it 0 times."""
        import function_app

        store, _ = blobs
        first, second = self._put(store, 'a/PT1H.json'), self._put(store, 'b/PT1H.json')
        mgr = MemoryCheckpoints()
        posts = []

        def post(url, data=None, headers=None, **_):
            posts.append(data)
            return Mock(status_code=500 if len(posts) == 2 else 200)  # the send for event 2 fails once

        done = (len(self.V2) - 2, 0, 2)  # offset before ']}', skip 0, 2 records
        with (
            patch.object(function_app, 'HTTP_MAX_RETRIES', 1),
            patch('function_app._build_checkpoint_manager', return_value=mgr),
            patch('function_app.requests.post', side_effect=post),
        ):
            with pytest.raises(function_app._SendFailedError):
                self._run(first, second)
            assert mgr.rows == {f'{TARGET_CONTAINER}/a/PT1H.json': done}
            self._run(first, second)  # the host's retry

        assert len(posts) == 3  # event 1 once, event 2 failed once + succeeded once
        assert mgr.rows == {f'{TARGET_CONTAINER}/a/PT1H.json': done, f'{TARGET_CONTAINER}/b/PT1H.json': done}


SNAP1 = (DATA / 'pt1h_snapshot1.json').read_bytes()
SNAP2 = (DATA / 'pt1h_snapshot2.json').read_bytes()  # SNAP1 + 2 appended records (real Network Watcher file)
RECORDS1 = json.loads(SNAP1)['records']
RECORDS2 = json.loads(SNAP2)['records']


class TestByteOffsetResume:
    """Byte-offset resume: read only [offset, end), send only new records, exactly once."""

    NAME = 'r/PT1H.json'
    KEY = f'{TARGET_CONTAINER}/r/PT1H.json'

    @pytest.fixture
    def store(self):
        """files: blob URL -> current bytes. reads: (url, offset) per open. heads: URL per HEAD. served: bytes sent."""
        s = SimpleNamespace(files={}, reads=[], heads=[], served=0, fail_after_chunks=None, chunk=64 * 1024)

        def open_(url, credential, offset=0):
            s.reads.append((url, offset))
            if url not in s.files:
                raise ResourceNotFoundError('BlobNotFound')
            data = s.files[url]
            s.served += max(len(data) - offset, 0)
            fail, s.fail_after_chunks = s.fail_after_chunks, None
            return fake_stream(data, offset, chunk=s.chunk, fail_after_chunks=fail)

        def size(url, credential):
            s.heads.append(url)
            if url not in s.files:
                raise ResourceNotFoundError('BlobNotFound')
            return len(s.files[url])

        with (
            patch('function_app.open_blob_stream', side_effect=open_),
            patch('function_app.blob_size', side_effect=size),
        ):
            yield s

    def _put(self, store, data):
        """Write the blob and return the BlobCreated event for it."""
        event = blob_created(self.NAME, len(data))
        store.files[event['data']['url']] = data
        return event

    @staticmethod
    def _run(mgr, *events):
        import function_app

        with patch('function_app._build_checkpoint_manager', return_value=mgr):
            function_app.vnet_flow_log_trigger([hub_message(e) for e in events])

    @staticmethod
    def _failing_post(posts, fail_at):
        """requests.post fake: call number `fail_at` (1-based) answers 500, the rest 200."""

        def post(url, data=None, headers=None, **_):
            posts.append(data)
            return Mock(status_code=500 if len(posts) == fail_at else 200)

        return post

    @staticmethod
    def _rows(posts):
        return [row for p in posts for row in decompress_and_parse_payload(p)]

    def test_real_snapshots_are_a_real_append(self):
        """The tests below rely on this: SNAP2 is SNAP1 with ']}' replaced by ',{...},{...}]}'."""
        assert SNAP2[: len(SNAP1) - 2] == SNAP1[:-2]
        assert SNAP2[len(SNAP1) - 2 : len(SNAP1) - 1] == b','
        assert RECORDS2[: len(RECORDS1)] == RECORDS1
        assert all(rows_of([r]) for r in RECORDS2)  # every record has at least 1 tuple

    # --- normal growth ---

    def test_first_read_sends_all_and_saves_offset_before_the_closing_brackets(self, store, captured_requests):
        mgr = MemoryCheckpoints()
        self._run(mgr, self._put(store, SNAP1))
        assert sent_rows(captured_requests) == rows_of(RECORDS1)
        assert SNAP1[-2:] == b']}'
        assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 0, len(RECORDS1))

    def test_append_reads_only_new_bytes_and_sends_only_new_records(self, store, captured_requests):
        mgr = MemoryCheckpoints()
        self._run(mgr, self._put(store, SNAP1))
        captured_requests.clear()
        event = self._put(store, SNAP2)
        self._run(mgr, event)
        assert store.reads[-1] == (event['data']['url'], len(SNAP1) - 2)  # never re-reads the old bytes
        assert sent_rows(captured_requests) == rows_of(RECORDS2[len(RECORDS1) :])
        assert mgr.rows[self.KEY] == (len(SNAP2) - 2, 0, len(RECORDS2))

    def test_growth_reads_each_byte_about_once_and_sends_each_row_once(self, store, captured_requests):
        """The O(n) promise: 10 appends cost about one read of the final file, not 10."""
        mgr = MemoryCheckpoints()
        steps = [RECORDS2[: n + 3] for n in range(0, len(RECORDS2) - 2, 3)]
        for records in steps:
            self._run(mgr, self._put(store, compact(records)))
        final = compact(steps[-1])
        assert len(steps) >= 9
        assert sent_rows(captured_requests) == rows_of(steps[-1])
        assert store.served <= len(final) + 2 * len(steps)
        assert mgr.rows[self.KEY] == (len(final) - 2, 0, len(steps[-1]))

    def test_two_appends_in_one_batch_read_once(self, store, captured_requests):
        """e1 is read when the blob is already SNAP2, so e1 reads everything and e2 is a duplicate."""
        mgr = MemoryCheckpoints()
        e1 = blob_created(self.NAME, len(SNAP1))
        e2 = self._put(store, SNAP2)
        self._run(mgr, e1, e2)
        assert len(store.reads) == 1
        assert sent_rows(captured_requests) == rows_of(RECORDS2)
        assert mgr.rows[self.KEY] == (len(SNAP2) - 2, 0, len(RECORDS2))

    # --- duplicate and replayed events ---

    def test_duplicate_event_does_not_read_or_send(self, store, captured_requests):
        mgr = MemoryCheckpoints()
        event = self._put(store, SNAP1)
        self._run(mgr, event)
        reads, updates = len(store.reads), len(mgr.updates)
        captured_requests.clear()
        self._run(mgr, event)
        assert (len(store.reads), store.heads, captured_requests, len(mgr.updates)) == (reads, [], [], updates)

    def test_replayed_older_event_is_skipped_not_reset_to_zero(self, store, captured_requests):
        """Regression: an old event (e.g. in a later batch) has a size below the offset. That is NOT a shrink."""
        mgr = MemoryCheckpoints()
        e1 = blob_created(self.NAME, len(SNAP1))
        e2 = self._put(store, SNAP2)
        self._run(mgr, e1, e2)
        captured_requests.clear()
        self._run(mgr, e1, e2)  # the host replays the whole batch: only e2 is kept, a duplicate
        self._run(mgr, e1)  # the old event alone
        assert captured_requests == []
        assert store.heads == [e1['data']['url']]  # one HEAD to check the real size
        assert mgr.rows[self.KEY] == (len(SNAP2) - 2, 0, len(RECORDS2))

    # --- re-created files ---

    def test_smaller_recreated_file_is_read_from_zero(self, store, captured_requests):
        mgr = MemoryCheckpoints()
        self._run(mgr, self._put(store, SNAP2))
        captured_requests.clear()
        small = compact(RECORDS1[:3])
        assert len(small) < len(SNAP2) - 2
        self._run(mgr, self._put(store, small))
        assert store.reads[-1][1] == 0
        assert sent_rows(captured_requests) == rows_of(RECORDS1[:3])
        assert mgr.rows[self.KEY] == (len(small) - 2, 0, 3)

    def test_bigger_recreated_file_with_bad_byte_at_offset_is_read_from_zero(self, store, captured_requests):
        mgr = MemoryCheckpoints()
        self._run(mgr, self._put(store, SNAP1))
        captured_requests.clear()
        head = b'{"records":['
        bigger = head + b' ' * len(SNAP1) + SNAP1[len(head) :]  # same records, but a space at the old offset
        self._run(mgr, self._put(store, bigger))
        assert [o for _, o in store.reads[-2:]] == [len(SNAP1) - 2, 0]
        assert sent_rows(captured_requests) == rows_of(RECORDS1)
        assert mgr.rows[self.KEY] == (len(bigger) - 2, 0, len(RECORDS1))

    def test_offset_past_the_end_of_the_real_blob_is_read_from_zero(self, store, captured_requests):
        """The event says big, but the blob is already smaller when read (HTTP 416 → BadOffsetError)."""
        mgr = MemoryCheckpoints()
        mgr.rows[self.KEY] = (len(SNAP2) - 2, 0, len(RECORDS2))
        event = blob_created(self.NAME, len(SNAP2) + 100)
        store.files[event['data']['url']] = compact(RECORDS1[:2])
        self._run(mgr, event)
        assert sent_rows(captured_requests) == rows_of(RECORDS1[:2])
        assert mgr.rows[self.KEY][2] == 2

    def test_deleted_blob_is_skipped_without_raising(self, store, captured_requests):
        mgr = MemoryCheckpoints()
        self._run(mgr, blob_created(self.NAME, 500))  # read → 404
        mgr.rows[self.KEY] = (900, 0, 5)
        self._run(mgr, blob_created(self.NAME, 10))  # HEAD → 404
        assert captured_requests == []
        assert mgr.updates == []

    # --- failures: progress is saved, replay sends the rest exactly once ---

    def test_send_failure_saves_records_sent_and_replay_sends_the_rest_once(self, store):
        import function_app

        mgr = MemoryCheckpoints()
        event = self._put(store, SNAP1)
        per_record = [len(rows_of([r])) for r in RECORDS1]
        fail_at = sum(per_record[:2]) + 1  # first send of record 3
        posts = []
        with (
            patch.object(function_app, 'BATCH_SIZE', 1),
            patch.object(function_app, 'HTTP_MAX_RETRIES', 1),
            patch('function_app.requests.post', side_effect=self._failing_post(posts, fail_at)),
        ):
            with pytest.raises(function_app._SendFailedError):
                self._run(mgr, event)
            assert mgr.rows[self.KEY] == (0, 2, 2)  # offset unchanged, 2 records sent
            self._run(mgr, event)  # the host's retry
        ok = [p for i, p in enumerate(posts, 1) if i != fail_at]
        assert self._rows(ok) == rows_of(RECORDS1)  # no loss, no repeat
        assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 0, len(RECORDS1))

    def test_failure_with_big_batches_repeats_at_most_one_batch(self, store):
        """BATCH_SIZE > tuples per record: a record counts as sent only after its last tuple's batch succeeds."""
        import function_app

        mgr = MemoryCheckpoints()
        event = self._put(store, SNAP1)
        posts = []
        with (
            patch.object(function_app, 'BATCH_SIZE', 50),
            patch.object(function_app, 'HTTP_MAX_RETRIES', 1),
            patch('function_app.requests.post', side_effect=self._failing_post(posts, 3)),
        ):
            with pytest.raises(function_app._SendFailedError):
                self._run(mgr, event)
            _, skip, _ = mgr.rows.get(self.KEY, (0, 0, 0))
            self._run(mgr, event)
        everything = rows_of(RECORDS1)
        assert len(rows_of(RECORDS1[:skip])) <= 100 < len(rows_of(RECORDS1[: skip + 1]))  # skip = records fully sent
        # Before the failure: 2 good batches (100 rows). The retry starts at the first unfinished record.
        assert self._rows(posts[:2] + posts[3:]) == everything[:100] + rows_of(RECORDS1[skip:])
        assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 0, len(RECORDS1))

    def test_killed_run_keeps_progress_and_the_rerun_repeats_at_most_one_batch(self, store):
        """A timeout kills the worker: no except/finally of ours saves anything. Progress saved during the read must."""
        import function_app

        class Killed(BaseException):  # like the host stopping the worker; `except Exception` does not catch it
            pass

        mgr = MemoryCheckpoints()
        event = self._put(store, SNAP1)
        posts = []

        def post(url, data=None, headers=None, **_):
            posts.append(data)
            if len(posts) == 4:
                raise Killed
            return Mock(status_code=200)

        with (
            patch.object(function_app, 'BATCH_SIZE', 50),
            patch.object(function_app, 'PROGRESS_SAVE_SECONDS', 0),
            patch('function_app.requests.post', side_effect=post),
        ):
            with pytest.raises(Killed):
                self._run(mgr, event)
            offset, skip, _ = mgr.rows[self.KEY]  # before the fix: no row at all
            assert offset == 0
            assert len(rows_of(RECORDS1[:skip])) <= 150 < len(rows_of(RECORDS1[: skip + 1]))  # 3 good batches
            self._run(mgr, event)  # the host's retry
        everything = rows_of(RECORDS1)
        sent = self._rows(posts[:3] + posts[4:])  # post 4 never reached Cortex
        assert not Counter(map(json.dumps, everything)) - Counter(map(json.dumps, sent))  # no loss
        assert len(sent) - len(everything) < 50 + max(
            len(rows_of([r])) for r in RECORDS1
        )  # repeats < 1 batch + 1 record
        assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 0, len(RECORDS1))

    def test_progress_is_not_saved_after_every_batch(self, store, captured_requests):
        """A 1 GB file has ~15,000 batches; one table write each would slow the read. Default: at most once a minute."""
        import function_app

        mgr = MemoryCheckpoints()
        with patch.object(function_app, 'BATCH_SIZE', 10):
            self._run(mgr, self._put(store, SNAP1))
        assert len(captured_requests) > 10
        assert len(mgr.updates) == 1  # only the final save

    def test_second_failure_on_a_resumed_slice_adds_to_the_skip_count(self, store, captured_requests):
        import function_app

        mgr = MemoryCheckpoints()
        self._run(mgr, self._put(store, SNAP1))  # captured_requests keeps this run off the network
        new = RECORDS1[:6]  # 6 appended records
        grown = appended(SNAP1, new)
        event = self._put(store, grown)
        per = [len(rows_of([r])) for r in new]
        posts, posts2, posts3 = [], [], []
        with patch.object(function_app, 'BATCH_SIZE', 1), patch.object(function_app, 'HTTP_MAX_RETRIES', 1):
            with (
                patch('function_app.requests.post', side_effect=self._failing_post(posts, sum(per[:2]) + 1)),
                pytest.raises(function_app._SendFailedError),
            ):
                self._run(mgr, event)
            assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 2, len(RECORDS1) + 2)
            with (
                patch('function_app.requests.post', side_effect=self._failing_post(posts2, sum(per[2:4]) + 1)),
                pytest.raises(function_app._SendFailedError),
            ):
                self._run(mgr, event)
            assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 4, len(RECORDS1) + 4)  # 2 + 2, not 2
            with patch('function_app.requests.post', side_effect=self._failing_post(posts3, 0)):
                self._run(mgr, event)
        assert self._rows(posts[:-1] + posts2[:-1] + posts3) == rows_of(new)
        assert mgr.rows[self.KEY] == (len(grown) - 2, 0, len(RECORDS1) + 6)

    def test_append_during_read_412_saves_progress_and_replay_finishes(self, store):
        import function_app

        mgr = MemoryCheckpoints()
        event = self._put(store, SNAP1)
        store.chunk = 997
        store.fail_after_chunks = len(SNAP1) // 2 // 997  # halfway through the file
        posts = []
        with (
            patch.object(function_app, 'BATCH_SIZE', 1),
            patch('function_app.requests.post', side_effect=self._failing_post(posts, 0)),
        ):
            with pytest.raises(function_app._SendFailedError):
                self._run(mgr, event)
            offset, skip, count = mgr.rows[self.KEY]
            assert offset == 0
            assert 0 < skip == count < len(RECORDS1)
            self._run(mgr, event)
        assert self._rows(posts) == rows_of(RECORDS1)
        assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 0, len(RECORDS1))

    def test_checkpoint_save_failure_after_success_does_not_raise(self, store, captured_requests):
        mgr = MemoryCheckpoints()
        mgr.update = Mock(side_effect=Exception('Table Storage unavailable'))
        self._run(mgr, self._put(store, SNAP1))
        assert sent_rows(captured_requests) == rows_of(RECORDS1)

    # --- cut-off tails and odd files ---

    @pytest.mark.parametrize('chunk', [7, 64 * 1024])
    def test_cut_off_tail_sends_complete_records_then_the_rest_exactly_once(self, store, captured_requests, chunk):
        mgr = MemoryCheckpoints()
        store.chunk = chunk
        self._run(mgr, self._put(store, SNAP1))
        captured_requests.clear()
        last = SNAP2.rindex(b',{')  # start of the last record
        self._run(mgr, self._put(store, SNAP2[: last + 20]))  # cut inside the last record: must not raise
        assert sent_rows(captured_requests) == rows_of(RECORDS2[len(RECORDS1) : -1])
        assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 1, len(RECORDS1) + 1)
        captured_requests.clear()
        self._run(mgr, self._put(store, SNAP2))
        assert sent_rows(captured_requests) == rows_of(RECORDS2[-1:])
        assert mgr.rows[self.KEY] == (len(SNAP2) - 2, 0, len(RECORDS2))

    def test_cut_off_first_record_sends_nothing_and_saves_nothing(self, store, captured_requests):
        mgr = MemoryCheckpoints()
        self._run(mgr, self._put(store, SNAP1[:500]))
        assert captured_requests == []
        assert mgr.updates == []

    def test_empty_records_array_never_saves_an_offset(self, store, captured_requests):
        """Resuming at offset 12 of '{"records":[]}' would fail: the next record has no leading comma."""
        mgr = MemoryCheckpoints()
        self._run(mgr, self._put(store, b'{"records":[]}'))
        assert mgr.updates == []
        self._run(mgr, self._put(store, compact(RECORDS1[:1])))
        assert store.reads[-1][1] == 0
        assert sent_rows(captured_requests) == rows_of(RECORDS1[:1])

    def test_bytes_after_closing_brackets_keep_the_offset_and_skip_by_count(self, store, captured_requests, caplog):
        mgr = MemoryCheckpoints()
        self._run(mgr, self._put(store, SNAP1 + b'\n'))
        assert mgr.rows[self.KEY] == (0, len(RECORDS1), len(RECORDS1))
        captured_requests.clear()
        self._run(mgr, self._put(store, SNAP2 + b'\n'))
        assert sent_rows(captured_requests) == rows_of(RECORDS2[len(RECORDS1) :])
        assert mgr.rows[self.KEY] == (0, len(RECORDS2), len(RECORDS2))
        assert 'not complete' in caplog.text

    # --- Cortex errors that only one payload has (review: retry forever only on errors a retry can fix) ---

    @staticmethod
    def _cortex(posts, answer):
        """requests.post fake: answer(rows) -> Mock response. Records the rows of every call."""

        def post(url, data=None, headers=None, **_):
            rows = decompress_and_parse_payload(data)
            posts.append(rows)
            return answer(rows)

        return post

    def test_413_splits_the_payload_until_it_fits_and_sends_every_row_once(self, store):
        mgr = MemoryCheckpoints()
        posts = []
        answer = self._cortex(posts, lambda rows: Mock(status_code=413 if len(rows) > 5 else 200))
        with patch('function_app.requests.post', side_effect=answer):
            self._run(mgr, self._put(store, SNAP1))
        ok = [r for rows in posts if len(rows) <= 5 for r in rows]
        assert sorted(map(json.dumps, ok)) == sorted(map(json.dumps, rows_of(RECORDS1)))
        assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 0, len(RECORDS1))

    def test_413_on_a_single_row_skips_it_and_the_file_goes_on(self, store, caplog):
        mgr = MemoryCheckpoints()
        posts = []
        big = rows_of(RECORDS1)[3]
        answer = self._cortex(posts, lambda rows: Mock(status_code=413 if big in rows else 200))
        with patch('function_app.requests.post', side_effect=answer):
            self._run(mgr, self._put(store, SNAP1))
        sent = [r for rows in posts if big not in rows for r in rows]
        assert sorted(map(json.dumps, sent + [big])) == sorted(map(json.dumps, rows_of(RECORDS1)))
        assert 'rejected 1 row(s)' in caplog.text
        assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 0, len(RECORDS1))

    def test_400_with_json_body_skips_that_payload_logs_the_correlation_id_and_goes_on(self, store, caplog):
        import function_app

        mgr = MemoryCheckpoints()
        posts = []
        bad = Mock(status_code=400)
        bad.json.return_value = {'error': 'invalid json', 'correlation_id': 'abc-123', 'timestamp': 't'}
        answer = self._cortex(posts, lambda rows: bad if len(posts) == 2 else Mock(status_code=200))
        with patch.object(function_app, 'BATCH_SIZE', 50), patch('function_app.requests.post', side_effect=answer):
            self._run(mgr, self._put(store, SNAP1))
        assert len(posts) > 2  # the file went on after the bad payload
        assert sum(map(len, posts)) == len(rows_of(RECORDS1))  # nothing retried
        assert 'abc-123' in caplog.text and 'invalid json' in caplog.text
        assert mgr.rows[self.KEY] == (len(SNAP1) - 2, 0, len(RECORDS1))

    @pytest.mark.parametrize('status', [400, 401, 403, 429, 500, 503])
    def test_errors_that_hit_all_data_raise_so_the_host_retries(self, store, status):
        """A plain-text 400 is a header problem (token, content-type): every payload would fail the same."""
        import function_app

        mgr = MemoryCheckpoints()
        resp = Mock(status_code=status)
        resp.json.side_effect = ValueError('not json')
        with (
            patch('function_app.requests.post', return_value=resp),
            pytest.raises(function_app._SendFailedError),
        ):
            self._run(mgr, self._put(store, SNAP1))
        assert self.KEY not in mgr.rows

    def test_batch_with_many_events_of_one_blob_reads_it_once_and_never_heads(self, store, captured_requests):
        mgr = MemoryCheckpoints()
        small, big = self._put(store, SNAP1), self._put(store, SNAP2)  # the blob now holds SNAP2
        self._run(mgr, small, big, small)
        assert len(store.reads) == 1 and store.heads == []
        assert sent_rows(captured_requests) == rows_of(RECORDS2)
        assert mgr.rows[self.KEY] == (len(SNAP2) - 2, 0, len(RECORDS2))

    @pytest.mark.parametrize('resumed', [False, True])
    def test_bad_json_in_a_complete_file_warns_and_moves_past_it(self, store, captured_requests, caplog, resumed):
        """A complete file (ends with ']}') that does not parse is bad data, not a cut-off append.
        Without a way out the offset never moves and every later record of the file is lost."""
        mgr = MemoryCheckpoints()
        base = SNAP1
        if resumed:
            self._run(mgr, self._put(store, SNAP1))
            captured_requests.clear()
            base = SNAP2
        third = base.index(b',{', base.index(b',{', len(SNAP1) - 2 if resumed else 0) + 1)
        broken = base[: third + 2] + b'!' + base[third + 2 :]  # bad byte inside a record
        self._run(mgr, self._put(store, broken))
        assert 'does not parse' in caplog.text and 'WARNING' in caplog.text
        assert mgr.rows[self.KEY][:2] == (len(broken) - 2, 0)  # moved to the end
        captured_requests.clear()
        grown = broken[:-2] + SNAP2[len(SNAP1) - 2 :]  # the next real append after it
        self._run(mgr, self._put(store, grown))
        assert store.reads[-1][1] == len(broken) - 2
        assert sent_rows(captured_requests) == rows_of(RECORDS2[len(RECORDS1) :])

    def test_cut_off_tail_logs_a_warning_and_keeps_the_offset(self, store, captured_requests, caplog):
        mgr = MemoryCheckpoints()
        self._run(mgr, self._put(store, SNAP1[:-30]))
        assert 'JSON ends early' in caplog.text and 'WARNING' in caplog.text
        assert mgr.rows[self.KEY][0] == 0

    def test_malformed_record_in_resumed_slice_is_skipped_and_offset_moves(self, store, captured_requests):
        mgr = MemoryCheckpoints()
        self._run(mgr, self._put(store, SNAP1))
        captured_requests.clear()
        new = copy.deepcopy(RECORDS2[len(RECORDS1) :])
        del new[0]['flowRecords']  # break the first new record
        grown = appended(SNAP1, new)  # a real append, so the read resumes at the offset
        self._run(mgr, self._put(store, grown))
        assert store.reads[-1][1] == len(SNAP1) - 2
        assert sent_rows(captured_requests) == rows_of(new[1:])
        assert mgr.rows[self.KEY] == (len(grown) - 2, 0, len(RECORDS1) + len(new))


class TestBuildCheckpointManagerWiring:
    """Real _build_checkpoint_manager → CheckpointManager; only the table SDK is fake."""

    URL = 'https://internalacct.table.core.windows.net/'
    CONN = 'UseDevelopmentStorage=true'

    @pytest.fixture
    def table_sdk(self, monkeypatch):
        import checkpoint

        calls = []

        class _Service:
            def __init__(self, endpoint, credential):
                calls.append((endpoint, credential))

            @classmethod
            def from_connection_string(cls, conn):
                calls.append((conn, None))
                return cls.__new__(cls)

            def get_table_client(self, name):
                return Mock()

            def create_table(self, name):
                pass

        monkeypatch.setattr(checkpoint, 'TableServiceClient', _Service)
        monkeypatch.setattr(checkpoint, '_checkpoint_manager_instance', None)
        return calls

    def test_table_url_wins_and_is_signed_by_the_managed_identity(self, table_sdk):
        import function_app

        with (
            patch.object(function_app, 'CHECKPOINT_TABLE_URL', self.URL),
            patch.object(function_app, 'CHECKPOINT_CONNECTION', self.CONN),
        ):
            assert function_app._build_checkpoint_manager() is not None
        assert len(table_sdk) == 1
        assert table_sdk[0][0] == self.URL
        assert table_sdk[0][1] is function_app._credential

    def test_connection_string_still_works_for_local_runs(self, table_sdk):
        import function_app

        with (
            patch.object(function_app, 'CHECKPOINT_TABLE_URL', None),
            patch.object(function_app, 'CHECKPOINT_CONNECTION', self.CONN),
        ):
            assert function_app._build_checkpoint_manager() is not None
        assert table_sdk == [(self.CONN, None)]


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])  # -s to show print output
