# Duplicate File Sniffer

Duplicate File Sniffer is a dependency-free Python utility for finding duplicate files across large local drives. It scans file metadata first, narrows candidates by file size, optionally uses a fast partial-file fingerprint, and finally confirms duplicates with a full file hash.

The tool is designed for large Windows storage layouts such as multiple data drives (`D:\`, `E:\`, `F:\`) and can be stopped and re-run without losing previously computed fingerprints and hashes.

## Features

- Scans one or more configurable roots, for example `D:\`, `E:\`, and `F:\`.
- Uses file size grouping before reading file contents.
- Uses an optional quick fingerprint based on file head, middle, and tail samples.
- Confirms duplicates with MD5 by default.
- Reads large files in chunks to avoid high memory usage.
- Stores a SQLite cache of:
  - scanned file tree metadata,
  - quick fingerprints,
  - full file hashes.
- Supports repeated runs: unchanged files reuse cached fingerprints and hashes.
- Prints progress during duplicate detection every configurable number of files.
- Skips common protected/system directories by configuration.
- Does **not** delete, move, or modify any scanned files.
- Writes CSV reports that can be opened in Excel, LibreOffice, or any spreadsheet tool.

## How It Works

The detection pipeline has three main stages:

1. **Scan file tree**
   - Walk the configured roots.
   - Record each file path, size, and modification time.
   - Save a file tree snapshot to the SQLite cache.

2. **Find duplicates**
   - Group files by size.
   - Only same-size files are candidates.
   - Optionally compute a quick fingerprint from file samples.
   - Only files with matching quick fingerprints are fully hashed.
   - Confirm final duplicate groups with full MD5 hashes.

3. **Write reports**
   - Generate CSV summary and detail files under the configured output directory.

## Requirements

- Python 3.10 or newer is recommended.
- No third-party Python packages are required.
- Works best on Windows, but the core logic uses standard Python libraries and can run on other platforms with suitable paths.

## Quick Start

Clone or download this repository, then run:

```bash
python duplicate_file_sniffer.py
```

On Windows with Anaconda Python, for example:

```bash
C:/ProgramData/Anaconda3/python.exe duplicate_file_sniffer.py
```

The default configuration scans:

```text
D:\
E:\
F:\
```

## Configuration

Edit `config.json` to change scan roots, excluded directories, cache location, and progress behavior.

Example:

```json
{
  "scan_roots": [
    "D:\\",
    "E:\\",
    "F:\\"
  ],
  "exclude_dirs": [
    "$RECYCLE.BIN",
    "System Volume Information",
    "WindowsApps"
  ],
  "min_file_size_bytes": 1,
  "hash_algorithm": "md5",
  "use_quick_fingerprint": true,
  "quick_fingerprint_bytes": 1048576,
  "read_chunk_bytes": 8388608,
  "output_dir": "reports",
  "cache_path": ".duplicate_file_sniffer_cache.sqlite3",
  "progress_interval": 1000
}
```

### Important Options

| Option | Description |
| --- | --- |
| `scan_roots` | Directories or drives to scan. |
| `exclude_dirs` | Directory names to skip during scanning. |
| `min_file_size_bytes` | Ignore files smaller than this size. Set to `1048576` to scan only files >= 1 MB. |
| `hash_algorithm` | Full-file hash algorithm. Defaults to `md5`. |
| `use_quick_fingerprint` | Enable or disable partial-file prefiltering. |
| `quick_fingerprint_bytes` | Number of bytes sampled from the head, middle, and tail of each candidate file. |
| `read_chunk_bytes` | Chunk size used when reading files for full hashing. |
| `output_dir` | Directory where CSV reports are written. |
| `cache_path` | SQLite cache file path. |
| `progress_interval` | Print progress after this many processed files. |

## Reports

The script writes three main report files:

```text
reports/duplicate_groups.csv
reports/duplicate_files.csv
reports/scan_errors.csv
```

### `duplicate_groups.csv`

One row per duplicate group. Useful for sorting by wasted space.

Important columns:

- `group_id`
- `md5`
- `file_size_bytes`
- `file_count`
- `duplicate_count`
- `wasted_size_bytes`
- `example_path`

### `duplicate_files.csv`

One row per duplicated file. Use `group_id` to view all files that belong to the same duplicate group.

Important columns:

- `group_id`
- `md5`
- `file_size_bytes`
- `path`
- `drive`
- `extension`
- `mtime`

### `scan_errors.csv`

Files or directories that could not be scanned or read. The script continues running when it encounters permission or access errors.

## Cache and Resume Behavior

The SQLite cache stores metadata, quick fingerprints, and full hashes keyed by:

- file path,
- file size,
- modification time,
- hash/fingerprint settings.

If the process is interrupted, already cached results are preserved. Running the script again will reuse cached values for unchanged files and continue processing the remaining work.

You may see SQLite sidecar files such as:

```text
.duplicate_file_sniffer_cache.sqlite3-wal
.duplicate_file_sniffer_cache.sqlite3-shm
```

These are normal.

## Safety

This tool is read-only with respect to scanned files. It only creates or updates:

- report files under `output_dir`,
- the SQLite cache file configured by `cache_path`.

It does not delete duplicate files automatically. Review the reports manually before removing anything.

## Tips for Large Drives

For a faster first pass, consider scanning only larger files:

```json
"min_file_size_bytes": 1048576
```

This ignores files smaller than 1 MB and is useful when you mainly want to recover disk space from duplicate videos, archives, backups, or large media files.

## License

Choose and add a license before publishing if you want others to reuse the project clearly. MIT is a common choice for small utilities.
