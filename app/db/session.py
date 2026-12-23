"""Separate PostgreSQL connection pools for staging DB and per-clinic target enclave DBs."""

from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Any, Iterator
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from app.config import get_settings
from app.core.secrets import SecretProviderError, get_secret_provider

_pool_lock = threading.Lock()
_staging_pool: ConnectionPool | None = None
_enclave_pools: dict[str, ConnectionPool] = {}


def get_staging_pool() -> ConnectionPool:
    global _staging_pool
    with _pool_lock:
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


def resolve_enclave_database_url(
    enclave_identifier: str | None = None,
    *,
    clinic_slug: str | None = None,
    secret_provider=None,
) -> str:
    """Resolve the target clinic's enclave Postgres URL via KeyVaultSecretProvider.

    In APP_ENV=local, checks per-enclave/per-clinic env overrides first and falls back to
    settings.enclave_database_url. Outside local, fails closed if no clinic-scoped secret exists.
    """
    settings = get_settings()
    provider = secret_provider or get_secret_provider()

    if enclave_identifier:
        try:
            return provider.get_enclave_database_url(clinic_slug=enclave_identifier)
        except SecretProviderError:
            if clinic_slug and clinic_slug != enclave_identifier:
                return provider.get_enclave_database_url(clinic_slug=clinic_slug)
            raise

    if clinic_slug:
        return provider.get_enclave_database_url(clinic_slug=clinic_slug)

    if settings.app_env != "local":
        raise SecretProviderError(
            "enclave_identifier is required to resolve target enclave DB outside APP_ENV=local."
        )
    return provider.get_enclave_database_url(clinic_slug=None)


def get_enclave_pool(
    enclave_identifier: str | None = None,
    *,
    clinic_slug: str | None = None,
    secret_provider=None,
) -> ConnectionPool:
    conninfo = resolve_enclave_database_url(
        enclave_identifier=enclave_identifier,
        clinic_slug=clinic_slug,
        secret_provider=secret_provider,
    )
    with _pool_lock:
        pool = _enclave_pools.get(conninfo)
        if pool is None:
            pool = ConnectionPool(
                conninfo=conninfo,
                min_size=1,
                max_size=10,
                kwargs={"row_factory": dict_row},
                open=True,
            )
            _enclave_pools[conninfo] = pool
        return pool


def get_clinic_enclave_meta(staging_c: psycopg.Connection, clinic_id: UUID | str) -> dict[str, Any]:
    """Fetch clinic slug and enclave_identifier from staging DB."""
    with staging_c.cursor() as cur:
        cur.execute(
            "SELECT id, slug, name, enclave_identifier FROM public.migration_clinics WHERE id = %s",
            (str(clinic_id),),
        )
        row = cur.fetchone()
    if not row:
        raise ValueError(f"clinic_not_found:{clinic_id}")
    return dict(row)


def close_pools() -> None:
    global _staging_pool
    with _pool_lock:
        if _staging_pool is not None:
            _staging_pool.close()
            _staging_pool = None
        for pool in _enclave_pools.values():
            pool.close()
        _enclave_pools.clear()


@contextmanager
def staging_conn() -> Iterator[psycopg.Connection]:
    with get_staging_pool().connection() as conn:
        yield conn


@contextmanager
def enclave_conn(
    enclave_identifier: str | None = None,
    *,
    clinic_slug: str | None = None,
    secret_provider=None,
) -> Iterator[psycopg.Connection]:
    pool = get_enclave_pool(
        enclave_identifier=enclave_identifier,
        clinic_slug=clinic_slug,
        secret_provider=secret_provider,
    )
    with pool.connection() as conn:
        yield conn


@contextmanager
def enclave_conn_for_clinic(
    staging_c: psycopg.Connection,
    clinic_id: UUID | str,
    *,
    secret_provider=None,
) -> Iterator[psycopg.Connection]:
    """Resolve clinic enclave_identifier from staging DB and yield a connection to THAT clinic's enclave."""
    meta = get_clinic_enclave_meta(staging_c, clinic_id)
    with enclave_conn(
        meta["enclave_identifier"],
        clinic_slug=meta["slug"],
        secret_provider=secret_provider,
    ) as conn:
        yield conn
