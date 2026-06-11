#!/usr/bin/env python
"""Duplicate file sniffer.

遍历指定目录，先按文件大小筛选候选文件，再用快速指纹预筛，最后用 MD5
确认重复文件，并输出 CSV 报告。

默认配置会扫描 D:\、E:\、F:\，不会删除或移动任何文件。
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sqlite3
import sys
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, TextIO

DEFAULT_CONFIG = {
    "scan_roots": ["D:\\", "E:\\", "F:\\"],
    "exclude_dirs": [
        "$RECYCLE.BIN",
        "System Volume Information",
        "WindowsApps",
    ],
    "min_file_size_bytes": 1,
    "hash_algorithm": "md5",
    "use_quick_fingerprint": True,
    "quick_fingerprint_bytes": 1048576,
    "read_chunk_bytes": 8388608,
    "output_dir": "reports",
    "cache_path": ".duplicate_file_sniffer_cache.sqlite3",
    "progress_interval": 1000,
}

EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
FILE_ATTRIBUTE_REPARSE_POINT = 0x400


@dataclass(frozen=True)
class FileRecord:
    path: Path
    size: int
    mtime: float


@dataclass(frozen=True)
class ScanError:
    path: str
    error_type: str
    error_message: str


@dataclass(frozen=True)
class DuplicateGroup:
    group_id: int
    md5: str
    size: int
    files: tuple[Path, ...]

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def duplicate_count(self) -> int:
        return max(0, len(self.files) - 1)

    @property
    def wasted_size(self) -> int:
        return self.size * self.duplicate_count


def format_size(size: int) -> str:
    """Return a human-readable size string."""
    if size < 1024:
        return f"{size} B"

    value = float(size)
    for unit in ("KB", "MB", "GB", "TB", "PB"):
        value /= 1024.0
        if value < 1024.0 or unit == "PB":
            return f"{value:.2f} {unit}"

    raise AssertionError("unreachable")


def _new_hash(algorithm: str = "md5") -> "hashlib._Hash":
    try:
        return hashlib.new(algorithm)
    except ValueError as exc:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}") from exc


def file_md5(path: Path, chunk_bytes: int = 8 * 1024 * 1024) -> str:
    """Calculate a file's MD5 in chunks."""
    digest = hashlib.md5()  # noqa: S324 - duplicate detection, not security.
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_bytes)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def file_hash(path: Path, algorithm: str = "md5", chunk_bytes: int = 8 * 1024 * 1024) -> str:
    """Calculate a file hash in chunks."""
    if algorithm.lower() == "md5":
        return file_md5(path, chunk_bytes=chunk_bytes)

    digest = _new_hash(algorithm)
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_bytes)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def quick_fingerprint(path: Path, sample_bytes: int = 1024 * 1024) -> str:
    """Return a quick fingerprint based on size + head/middle/tail samples.

    这不是最终判重依据，只用于把明显不同的同大小文件提前排除。
    """
    size = path.stat().st_size
    digest = hashlib.md5()  # noqa: S324 - duplicate prefilter, not security.
    digest.update(str(size).encode("ascii"))
    digest.update(b"\0")

    if size == 0:
        return f"0:{EMPTY_MD5}"

    sample_bytes = max(1, int(sample_bytes))
    offsets = [0]
    if size > sample_bytes:
        offsets.append(max(0, (size - sample_bytes) // 2))
        offsets.append(max(0, size - sample_bytes))

    # 保持顺序并去重，避免小文件重复读取同一段。
    unique_offsets = list(dict.fromkeys(offsets))

    with path.open("rb") as fh:
        for offset in unique_offsets:
            fh.seek(offset)
            digest.update(str(offset).encode("ascii"))
            digest.update(b":")
            digest.update(fh.read(min(sample_bytes, size - offset)))
            digest.update(b"\0")

    return f"{size}:{digest.hexdigest()}"


def _is_reparse_point(entry: os.DirEntry[str]) -> bool:
    try:
        attrs = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
    except OSError:
        return False
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def _is_excluded_dir(name: str, exclude_dirs: set[str]) -> bool:
    return name.lower() in exclude_dirs


@dataclass
class ProgressReporter:
    total_fingerprint: int = 0
    total_hash: int = 0
    interval: int = 1000
    stream: TextIO | None = None
    fingerprint_done: int = 0
    fingerprint_cache_hits: int = 0
    hash_done: int = 0
    hash_cache_hits: int = 0
    duplicate_groups_found: int = 0
    started_at: float = 0.0

    def __post_init__(self) -> None:
        self.interval = max(1, int(self.interval))
        self.stream = self.stream or sys.stdout
        self.started_at = time.time()

    def _emit(self, message: str) -> None:
        print(message, file=self.stream, flush=True)

    def begin(self, candidate_files: int, size_groups: int) -> None:
        self._emit(f"  Same-size candidate files: {candidate_files}")
        self._emit(f"  Same-size groups to check: {size_groups}")

    def set_total_fingerprint(self, total: int) -> None:
        self.total_fingerprint = total
        if total:
            self._emit(f"  Files needing quick fingerprint check: {total}")

    def set_total_hash(self, total: int) -> None:
        self.total_hash = total
        if total:
            self._emit(f"  Files needing full hash check: {total}")

    def fingerprint_progress(self, *, cache_hit: bool = False, path: Path | None = None) -> None:
        self.fingerprint_done += 1
        if cache_hit:
            self.fingerprint_cache_hits += 1
        if self.fingerprint_done % self.interval == 0 or self.fingerprint_done == self.total_fingerprint:
            self._emit(
                "  Quick fingerprinted: "
                f"{self.fingerprint_done}/{self.total_fingerprint} "
                f"(cache hits: {self.fingerprint_cache_hits})"
                + (f" current: {path}" if path else "")
            )

    def hash_progress(self, *, cache_hit: bool = False, path: Path | None = None) -> None:
        self.hash_done += 1
        if cache_hit:
            self.hash_cache_hits += 1
        if self.hash_done % self.interval == 0 or self.hash_done == self.total_hash:
            elapsed = max(0.001, time.time() - self.started_at)
            rate = self.hash_done / elapsed
            self._emit(
                "  Full hashed: "
                f"{self.hash_done}/{self.total_hash} "
                f"(cache hits: {self.hash_cache_hits}, groups found: {self.duplicate_groups_found}, "
                f"rate: {rate:.1f}/s)"
                + (f" current: {path}" if path else "")
            )

    def group_found(self) -> None:
        self.duplicate_groups_found += 1


class CacheStore:
    """SQLite cache for file tree snapshots, quick fingerprints, and full hashes."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.conn: sqlite3.Connection | None = None

    def __enter__(self) -> "CacheStore":
        self.open()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def open(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self._init_schema()

    def close(self) -> None:
        if self.conn is not None:
            self.conn.commit()
            self.conn.close()
            self.conn = None

    def _connection(self) -> sqlite3.Connection:
        if self.conn is None:
            raise RuntimeError("CacheStore is not open")
        return self.conn

    def _init_schema(self) -> None:
        conn = self._connection()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS files (
                path TEXT PRIMARY KEY,
                size INTEGER NOT NULL,
                mtime REAL NOT NULL,
                last_seen_run TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS fingerprints (
                path TEXT PRIMARY KEY,
                size INTEGER NOT NULL,
                mtime REAL NOT NULL,
                sample_bytes INTEGER NOT NULL,
                fingerprint TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS hashes (
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                mtime REAL NOT NULL,
                algorithm TEXT NOT NULL,
                digest TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (path, algorithm)
            );
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                file_count INTEGER NOT NULL,
                completed_at TEXT
            );
            """
        )
        conn.commit()

    @staticmethod
    def _now_text() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _path_text(record: FileRecord) -> str:
        return str(record.path.resolve())

    def begin_run(self, files: list[FileRecord]) -> str:
        run_id = datetime.now().strftime("%Y%m%d-%H%M%S")
        conn = self._connection()
        conn.execute(
            "INSERT OR REPLACE INTO runs(run_id, started_at, file_count, completed_at) VALUES (?, ?, ?, NULL)",
            (run_id, self._now_text(), len(files)),
        )
        self.upsert_file_tree(files, run_id=run_id)
        conn.commit()
        return run_id

    def complete_run(self, run_id: str) -> None:
        conn = self._connection()
        conn.execute("UPDATE runs SET completed_at = ? WHERE run_id = ?", (self._now_text(), run_id))
        conn.commit()

    def upsert_file_tree(self, files: Iterable[FileRecord], run_id: str | None = None) -> None:
        run_id = run_id or datetime.now().strftime("%Y%m%d-%H%M%S")
        now = self._now_text()
        rows = [(self._path_text(record), record.size, record.mtime, run_id, now) for record in files]
        conn = self._connection()
        conn.executemany(
            """
            INSERT INTO files(path, size, mtime, last_seen_run, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                size=excluded.size,
                mtime=excluded.mtime,
                last_seen_run=excluded.last_seen_run,
                updated_at=excluded.updated_at
            """,
            rows,
        )
        conn.commit()

    def get_fingerprint(self, record: FileRecord, sample_bytes: int = 1024 * 1024) -> str | None:
        row = self._connection().execute(
            """
            SELECT fingerprint FROM fingerprints
            WHERE path = ? AND size = ? AND mtime = ? AND sample_bytes = ?
            """,
            (self._path_text(record), record.size, record.mtime, int(sample_bytes)),
        ).fetchone()
        return None if row is None else str(row[0])

    def set_fingerprint(self, record: FileRecord, fingerprint: str, sample_bytes: int = 1024 * 1024) -> None:
        self._connection().execute(
            """
            INSERT OR REPLACE INTO fingerprints(path, size, mtime, sample_bytes, fingerprint, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (self._path_text(record), record.size, record.mtime, int(sample_bytes), fingerprint, self._now_text()),
        )
        self._connection().commit()

    def get_hash(self, record: FileRecord, algorithm: str = "md5") -> str | None:
        row = self._connection().execute(
            """
            SELECT digest FROM hashes
            WHERE path = ? AND size = ? AND mtime = ? AND algorithm = ?
            """,
            (self._path_text(record), record.size, record.mtime, algorithm.lower()),
        ).fetchone()
        return None if row is None else str(row[0])

    def set_hash(self, record: FileRecord, algorithm: str, digest: str) -> None:
        self._connection().execute(
            """
            INSERT OR REPLACE INTO hashes(path, size, mtime, algorithm, digest, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (self._path_text(record), record.size, record.mtime, algorithm.lower(), digest, self._now_text()),
        )
        self._connection().commit()

    def count_hashes(self) -> int:
        row = self._connection().execute("SELECT COUNT(*) FROM hashes").fetchone()
        return int(row[0])

    def count_fingerprints(self) -> int:
        row = self._connection().execute("SELECT COUNT(*) FROM fingerprints").fetchone()
        return int(row[0])


class DuplicateFileSniffer:
    def __init__(
        self,
        scan_roots: Iterable[str | Path],
        exclude_dirs: Iterable[str] | None = None,
        min_file_size_bytes: int = 1,
        use_quick_fingerprint: bool = True,
        quick_fingerprint_bytes: int = 1024 * 1024,
        read_chunk_bytes: int = 8 * 1024 * 1024,
        hash_algorithm: str = "md5",
    ) -> None:
        self.scan_roots = [Path(root) for root in scan_roots]
        self.exclude_dirs = {name.lower() for name in (exclude_dirs or [])}
        self.min_file_size_bytes = max(0, int(min_file_size_bytes))
        self.use_quick_fingerprint = bool(use_quick_fingerprint)
        self.quick_fingerprint_bytes = int(quick_fingerprint_bytes)
        self.read_chunk_bytes = int(read_chunk_bytes)
        self.hash_algorithm = hash_algorithm

    def scan_files(self) -> tuple[list[FileRecord], list[ScanError]]:
        files: list[FileRecord] = []
        errors: list[ScanError] = []

        for root in self.scan_roots:
            if not root.exists():
                errors.append(ScanError(str(root), "RootNotFound", "Scan root does not exist"))
                continue
            if root.is_file():
                self._add_file(root, files, errors)
                continue
            self._walk_dir(root, files, errors)

        return files, errors

    def _walk_dir(self, directory: Path, files: list[FileRecord], errors: list[ScanError]) -> None:
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    path = Path(entry.path)
                    try:
                        if entry.is_symlink() or _is_reparse_point(entry):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if _is_excluded_dir(entry.name, self.exclude_dirs):
                                continue
                            self._walk_dir(path, files, errors)
                        elif entry.is_file(follow_symlinks=False):
                            self._add_file(path, files, errors)
                    except OSError as exc:
                        errors.append(ScanError(str(path), type(exc).__name__, str(exc)))
        except OSError as exc:
            errors.append(ScanError(str(directory), type(exc).__name__, str(exc)))

    def _add_file(self, path: Path, files: list[FileRecord], errors: list[ScanError]) -> None:
        try:
            stat = path.stat()
        except OSError as exc:
            errors.append(ScanError(str(path), type(exc).__name__, str(exc)))
            return

        if stat.st_size < self.min_file_size_bytes:
            return

        files.append(FileRecord(path=path, size=stat.st_size, mtime=stat.st_mtime))


def _group_by_size(files: Iterable[FileRecord]) -> dict[int, list[FileRecord]]:
    by_size: dict[int, list[FileRecord]] = defaultdict(list)
    for record in files:
        by_size[record.size].append(record)
    return by_size


def _fingerprint_for_record(record: FileRecord, sample_bytes: int, cache: CacheStore | None = None) -> tuple[str, bool]:
    if cache is not None:
        cached = cache.get_fingerprint(record, sample_bytes=sample_bytes)
        if cached is not None:
            return cached, True
    fingerprint = quick_fingerprint(record.path, sample_bytes=sample_bytes)
    if cache is not None:
        cache.set_fingerprint(record, fingerprint, sample_bytes=sample_bytes)
    return fingerprint, False


def _hash_for_record(
    record: FileRecord,
    algorithm: str,
    chunk_bytes: int,
    cache: CacheStore | None = None,
) -> tuple[str, bool]:
    if record.size == 0 and algorithm.lower() == "md5":
        return EMPTY_MD5, False
    if cache is not None:
        cached = cache.get_hash(record, algorithm=algorithm)
        if cached is not None:
            return cached, True
    digest = file_hash(record.path, algorithm=algorithm, chunk_bytes=chunk_bytes)
    if cache is not None:
        cache.set_hash(record, algorithm, digest)
    return digest, False


def find_duplicate_groups(
    files: Iterable[FileRecord],
    *,
    use_quick_fingerprint: bool = True,
    quick_fingerprint_bytes: int = 1024 * 1024,
    hash_algorithm: str = "md5",
    read_chunk_bytes: int = 8 * 1024 * 1024,
    cache: CacheStore | None = None,
    progress: ProgressReporter | None = None,
) -> list[DuplicateGroup]:
    """Find duplicate groups from scanned file records."""
    duplicate_groups: list[DuplicateGroup] = []
    group_id = 1
    size_groups = {size: records for size, records in _group_by_size(files).items() if len(records) > 1}
    candidate_file_count = sum(len(records) for records in size_groups.values())

    if progress is not None:
        progress.begin(candidate_file_count, len(size_groups))
        if use_quick_fingerprint:
            progress.set_total_fingerprint(sum(len(records) for size, records in size_groups.items() if size > 0))

    hash_candidates: list[list[FileRecord]] = []
    for size, same_size_records in size_groups.items():
        if use_quick_fingerprint and size > 0:
            by_fingerprint: dict[str, list[FileRecord]] = defaultdict(list)
            for record in same_size_records:
                try:
                    fingerprint, cache_hit = _fingerprint_for_record(
                        record,
                        sample_bytes=quick_fingerprint_bytes,
                        cache=cache,
                    )
                except OSError:
                    continue
                by_fingerprint[fingerprint].append(record)
                if progress is not None:
                    progress.fingerprint_progress(cache_hit=cache_hit, path=record.path)
            hash_candidates.extend(records for records in by_fingerprint.values() if len(records) > 1)
        else:
            hash_candidates.append(same_size_records)

    if progress is not None:
        progress.set_total_hash(sum(len(records) for records in hash_candidates))

    for candidate_records in hash_candidates:
        by_hash: dict[str, list[Path]] = defaultdict(list)
        for record in candidate_records:
            try:
                digest, cache_hit = _hash_for_record(
                    record,
                    algorithm=hash_algorithm,
                    chunk_bytes=read_chunk_bytes,
                    cache=cache,
                )
            except OSError:
                continue
            by_hash[digest].append(record.path)
            if progress is not None:
                progress.hash_progress(cache_hit=cache_hit, path=record.path)

        for digest, paths in by_hash.items():
            if len(paths) > 1:
                duplicate_groups.append(
                    DuplicateGroup(
                        group_id=group_id,
                        md5=digest,
                        size=candidate_records[0].size,
                        files=tuple(sorted(paths, key=lambda p: str(p).lower())),
                    )
                )
                if progress is not None:
                    progress.group_found()
                group_id += 1

    duplicate_groups.sort(key=lambda group: group.wasted_size, reverse=True)
    return [
        DuplicateGroup(group_id=index, md5=group.md5, size=group.size, files=group.files)
        for index, group in enumerate(duplicate_groups, start=1)
    ]


def _drive_of(path: Path) -> str:
    drive = path.drive
    if drive:
        return drive
    parts = path.parts
    return parts[0] if parts else ""


def _mtime_text(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")


def write_reports(groups: list[DuplicateGroup], errors: list[ScanError], output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    groups_csv = output_dir / "duplicate_groups.csv"
    with groups_csv.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "group_id",
                "md5",
                "file_size_bytes",
                "file_size_human",
                "file_count",
                "duplicate_count",
                "wasted_size_bytes",
                "wasted_size_human",
                "example_path",
            ],
        )
        writer.writeheader()
        for group in groups:
            writer.writerow(
                {
                    "group_id": group.group_id,
                    "md5": group.md5,
                    "file_size_bytes": group.size,
                    "file_size_human": format_size(group.size),
                    "file_count": group.file_count,
                    "duplicate_count": group.duplicate_count,
                    "wasted_size_bytes": group.wasted_size,
                    "wasted_size_human": format_size(group.wasted_size),
                    "example_path": str(group.files[0]) if group.files else "",
                }
            )

    files_csv = output_dir / "duplicate_files.csv"
    with files_csv.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "group_id",
                "md5",
                "file_size_bytes",
                "file_size_human",
                "path",
                "drive",
                "extension",
                "mtime",
            ],
        )
        writer.writeheader()
        for group in groups:
            for path in group.files:
                try:
                    mtime = _mtime_text(path.stat().st_mtime)
                except OSError:
                    mtime = ""
                writer.writerow(
                    {
                        "group_id": group.group_id,
                        "md5": group.md5,
                        "file_size_bytes": group.size,
                        "file_size_human": format_size(group.size),
                        "path": str(path),
                        "drive": _drive_of(path),
                        "extension": path.suffix.lower(),
                        "mtime": mtime,
                    }
                )

    errors_csv = output_dir / "scan_errors.csv"
    with errors_csv.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["path", "error_type", "error_message"])
        writer.writeheader()
        for error in errors:
            writer.writerow(
                {
                    "path": error.path,
                    "error_type": error.error_type,
                    "error_message": error.error_message,
                }
            )


def load_config(config_path: Path) -> dict[str, Any]:
    if not config_path.exists():
        return dict(DEFAULT_CONFIG)

    with config_path.open("r", encoding="utf-8") as fh:
        user_config = json.load(fh)

    config = dict(DEFAULT_CONFIG)
    config.update(user_config)
    return config


def write_default_config(config_path: Path) -> None:
    config_path.write_text(
        json.dumps(DEFAULT_CONFIG, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def run(config: dict[str, Any]) -> int:
    sniffer = DuplicateFileSniffer(
        scan_roots=config["scan_roots"],
        exclude_dirs=config.get("exclude_dirs", []),
        min_file_size_bytes=config.get("min_file_size_bytes", 1),
        use_quick_fingerprint=config.get("use_quick_fingerprint", True),
        quick_fingerprint_bytes=config.get("quick_fingerprint_bytes", 1024 * 1024),
        read_chunk_bytes=config.get("read_chunk_bytes", 8 * 1024 * 1024),
        hash_algorithm=config.get("hash_algorithm", "md5"),
    )

    print("[1/3] Scanning files...")
    files, errors = sniffer.scan_files()
    print(f"  Scanned files: {len(files)}")
    print(f"  Scan errors: {len(errors)}")

    print("[2/3] Finding duplicates...")
    cache_path = Path(config.get("cache_path", ".duplicate_file_sniffer_cache.sqlite3"))
    progress = ProgressReporter(interval=config.get("progress_interval", 1000))
    print(f"  Cache file: {cache_path.resolve()}")
    with CacheStore(cache_path) as cache:
        run_id = cache.begin_run(files)
        print(f"  File tree snapshot saved. Run id: {run_id}")
        groups = find_duplicate_groups(
            files,
            use_quick_fingerprint=sniffer.use_quick_fingerprint,
            quick_fingerprint_bytes=sniffer.quick_fingerprint_bytes,
            hash_algorithm=sniffer.hash_algorithm,
            read_chunk_bytes=sniffer.read_chunk_bytes,
            cache=cache,
            progress=progress,
        )
        cache.complete_run(run_id)
        print(f"  Cached quick fingerprints: {cache.count_fingerprints()}")
        print(f"  Cached full hashes: {cache.count_hashes()}")
    duplicate_file_count = sum(group.file_count for group in groups)
    wasted_size = sum(group.wasted_size for group in groups)
    print(f"  Duplicate groups: {len(groups)}")
    print(f"  Duplicate files in groups: {duplicate_file_count}")
    print(f"  Potential wasted space: {format_size(wasted_size)}")

    print("[3/3] Writing reports...")
    output_dir = Path(config.get("output_dir", "reports"))
    write_reports(groups, errors, output_dir)
    print(f"  Reports written to: {output_dir.resolve()}")
    print("Done. No files were deleted or moved.")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Find duplicate files by size + quick fingerprint + MD5.")
    parser.add_argument(
        "--config",
        default="config.json",
        help="Path to JSON config file. Default: config.json",
    )
    parser.add_argument(
        "--write-default-config",
        action="store_true",
        help="Write default config.json and exit.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    config_path = Path(args.config)

    if args.write_default_config:
        write_default_config(config_path)
        print(f"Default config written to: {config_path.resolve()}")
        return 0

    config = load_config(config_path)
    return run(config)


if __name__ == "__main__":
    raise SystemExit(main())
