# VNET Flow Logs (Event Grid) - Tests

Run every command from `vnet-flow-logs-eventgrid/`.

## Run

```bash
python -m pytest tests -q                    # everything (live tests skip without LIVE_STORAGE_ACCOUNT)
python -m pytest tests -q -m "not memory"    # fast run, without the memory tests
python -m pytest tests -q -m memory -s       # memory tests only, with the numbers printed
```

## Test files

| File | What it checks |
|---|---|
| [`test_cortex_function.py`](test_cortex_function.py) | The Event Hub trigger end to end: event parsing, URL guard, byte-offset resume, checkpoints, retries, Cortex errors (413 split, 400 skip), cleanup timer |
| [`test_blob_reader.py`](test_blob_reader.py) | Event Grid event parsing and the streaming blob reader |
| [`test_blob_reader_sdk.py`](test_blob_reader_sdk.py) | The blob reader against the real Azure SDK (only the HTTP call is faked): ranges, ETag pinning, append during a read (412) |
| [`test_blob_reader_live.py`](test_blob_reader_live.py) | The blob reader against a real storage account. Skipped unless `LIVE_STORAGE_ACCOUNT` is set (see the file docstring) |
| [`test_checkpoint.py`](test_checkpoint.py) | The checkpoint table: offsets, bad values, stale-row cleanup |
| [`test_arm_template.py`](test_arm_template.py) | Static checks on `arm_template/private_storage.json` |
| [`test_memory_benchmark.py`](test_memory_benchmark.py) | Peak memory of the Python worker stays flat as files grow (marker `memory`) |

The large-file test is described in [`LARGE_FILE_TEST.md`](LARGE_FILE_TEST.md).

## Helpers

- [`generate_large_test_file.py`](generate_large_test_file.py): builds synthetic flow-log files. The tests use it in memory.
  Run `python tests/generate_large_test_file.py` to write `tests/large_PT1H.json` (100 records × 10,000 tuples, about 73 MB) for manual profiling.
- [`run_large_file_test.py`](run_large_file_test.py): runs the large-file test with detailed output.
- [`data/`](data/): small flow-log and Event Grid samples (anonymized, or copied from Microsoft docs).
