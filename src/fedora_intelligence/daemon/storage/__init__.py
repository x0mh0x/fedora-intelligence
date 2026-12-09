"""SQLite WAL persistence layer for fi-daemon."""

from .migrations import SCHEMA_VERSION, DatabaseSchemaError, apply_migrations
from .repository import StateRepository, StorageError

__all__ = [
    "SCHEMA_VERSION",
    "DatabaseSchemaError",
    "StateRepository",
    "StorageError",
    "apply_migrations",
]
