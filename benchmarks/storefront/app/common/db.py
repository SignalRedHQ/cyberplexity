"""Thin database helpers shared by every module."""
import sqlite3
from contextlib import contextmanager

DATABASE = "/var/lib/storefront/store.db"


def connect():
    connection = sqlite3.connect(DATABASE, isolation_level=None)
    connection.row_factory = sqlite3.Row
    return connection


def fetch_one(sql, params=()):
    with connect() as connection:
        return connection.execute(sql, params).fetchone()


def fetch_all(sql, params=()):
    with connect() as connection:
        return connection.execute(sql, params).fetchall()


def execute(sql, params=()):
    with connect() as connection:
        return connection.execute(sql, params).rowcount


@contextmanager
def transaction():
    """BEGIN IMMEDIATE takes the write lock before the first read."""
    connection = connect()
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield connection
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    finally:
        connection.close()
