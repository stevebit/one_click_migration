"""Separate PostgreSQL connection pools for staging DB and target enclave DB."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from app.config import get_settings

_staging_pool: ConnectionPool | None = None
_enclave_pool: ConnectionPool | None = None


def get_staging_pool() -> ConnectionPool:
    global _staging_pool
    if _staging_pool is None:
        settings = get_settings()
        _staging_pool = ConnectionPool(
            conninfo=settings.staging_database_url,
            min_size=1,
            max_size=10,
            kwargs={"row_factory": dict_row},
            open=True,
        )
    return _staging_pool


def get_enclave_pool() -> ConnectionPool:
    global _enclave_pool
    if _enclave_pool is None:
        settings = get_settings()
        _enclave_pool = ConnectionPool(
            conninfo=settings.enclave_database_url,
            min_size=1,
            max_size=10,
            kwargs={"row_factory": dict_row},
            open=True,
        )
    return _enclave_pool


def close_pools() -> None:
    global _staging_pool, _enclave_pool
    if _staging_pool is not None:
        _staging_pool.close()
        _staging_pool = None
    if _enclave_pool is not None:
        _enclave_pool.close()
        _enclave_pool = None


@contextmanager
def staging_conn() -> Iterator[psycopg.Connection]:
    with get_staging_pool().connection() as conn:
        yield conn


@contextmanager
def enclave_conn() -> Iterator[psycopg.Connection]:
    with get_enclave_pool().connection() as conn:
        yield conn
