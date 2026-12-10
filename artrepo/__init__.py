"""Artifact repository: WAL + immutable index segments + content-addressed packages.

Stdlib-only implementation. See README.md for the HTTP API and storage layout.
"""

__version__ = "1.0.0"
WAL_FORMAT = "artrepo-wal/1"
SNAPSHOT_FORMAT = "artrepo-snapshot/1"
INDEX_FORMAT = "artrepo-index/1"
