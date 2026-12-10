from contextlib import contextmanager
import os

import mysql.connector


db_config = {
    "host": os.getenv("OSINT_DB_HOST", "localhost"),
    "user": os.getenv("OSINT_DB_USER", "root"),
    "password": os.getenv("OSINT_DB_PASSWORD"),
    "database": os.getenv("OSINT_DB_NAME", "osint_toolkit"),
    "connection_timeout": 10,
}


def get_connection():
    return mysql.connector.connect(**db_config)


@contextmanager
def _transaction():
    with get_connection() as connection:
        try:
            with connection.cursor() as cursor:
                yield cursor
            connection.commit()
        except Exception:
            connection.rollback()
            raise


def _insert_scan(cursor, domain):
    cursor.execute("INSERT INTO scans (domain) VALUES (%s)", (domain,))
    return cursor.lastrowid


def _flatten(data, prefix=""):
    if isinstance(data, dict):
        for key, value in data.items():
            field = f"{prefix}.{key}" if prefix else key
            yield from _flatten(value, field)
    elif isinstance(data, (list, tuple, set)):
        for value in data:
            yield from _flatten(value, prefix)
    else:
        yield prefix, str(data) if data is not None else None


def _insert_results(cursor, scan_id, module, results):
    rows = [
        (scan_id, module, field, value)
        for field, value in _flatten(results)
    ]
    if rows:
        cursor.executemany(
            "INSERT INTO scan_results (scan_id, module, field, value) "
            "VALUES (%s, %s, %s, %s)",
            rows,
        )


def create_scan(domain):
    with _transaction() as cursor:
        return _insert_scan(cursor, domain)


def save_results(scan_id, module, results):
    with _transaction() as cursor:
        _insert_results(cursor, scan_id, module, results)


def save_scan(domain, results):
    with _transaction() as cursor:
        scan_id = _insert_scan(cursor, domain)
        for module, data in results.items():
            _insert_results(cursor, scan_id, module, data)
    return scan_id
