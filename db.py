"""
db.py – inicjalizacja bazy i helper do połączeń.

Zasady:
  - WYŁĄCZNIE zapytania parametryzowane (placeholder ?)
  - ZAKAZ konkatenacji SQL z danymi użytkownika
  - Aplikacja ma uprawnienia tylko do SELECT/INSERT/UPDATE
    (DROP/CREATE tylko w init_db, które jest oddzielnym skryptem)
"""

import aiosqlite
import logging

DB_PATH = "helpdesk.db"
logger = logging.getLogger("helpdesk.db")


async def get_db() -> aiosqlite.Connection:
    """Zwraca połączenie z bazą. Używaj jako dependency FastAPI lub context manager."""
    conn = await aiosqlite.connect(DB_PATH)
    conn.row_factory = aiosqlite.Row
    # Włącz WAL dla lepszej współbieżności odczytu
    await conn.execute("PRAGMA journal_mode=WAL")
    # Ograniczenie: aplikacja nie może tworzyć ani usuwać tabel w runtime.
    # Migracje schematów wykonuje się osobnym skryptem (migrate.py).
    return conn


async def init_db():
    """
    Tworzy schemat przy pierwszym uruchomieniu.
    W produkcji zastąp narzędziem migracyjnym (Alembic).
    """
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id          TEXT PRIMARY KEY,          -- UUID v4, nigdy int
                email       TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,           -- bcrypt, cost >= 12
                role        TEXT NOT NULL DEFAULT 'user'
                                CHECK(role IN ('user','operator','admin')),
                created_at  TEXT NOT NULL
                                DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS login_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          TEXT NOT NULL
                                DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
                ip          TEXT NOT NULL,
                success     INTEGER NOT NULL,   -- 0 / 1
                user_id     TEXT                -- NULL przy niepowodzeniu
            )
        """)
        # ── Tabela zgłoszeń ──────────────────────────────────────────────
        await db.execute("""
            CREATE TABLE IF NOT EXISTS tickets (
                id          TEXT PRIMARY KEY,
                title       TEXT NOT NULL
                                CHECK(length(title) <= 200),
                description TEXT NOT NULL
                                CHECK(length(description) <= 5000),
                priority    TEXT NOT NULL DEFAULT 'MEDIUM'
                                CHECK(priority IN ('LOW','MEDIUM','HIGH')),
                status      TEXT NOT NULL DEFAULT 'OPEN'
                                CHECK(status IN ('OPEN','IN_PROGRESS','CLOSED')),
                created_by  TEXT NOT NULL
                                REFERENCES users(id) ON DELETE CASCADE,
                created_at  TEXT NOT NULL
                                DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
                updated_at  TEXT NOT NULL
                                DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
            )
        """)
        await db.commit()

        # ── Migracja: dodaj assigned_to jeśli kolumna nie istnieje ──────────
        # SQLite nie obsługuje IF NOT EXISTS w ALTER TABLE; try/except jest
        # idiomatycznym rozwiązaniem – błąd "duplicate column name" ignorujemy.
        try:
            await db.execute(
                "ALTER TABLE tickets ADD COLUMN assigned_to TEXT REFERENCES users(id)"
            )
            await db.commit()
            logger.info("Migracja: dodano kolumnę assigned_to do tickets.")
        except Exception:
            pass  # kolumna już istnieje

    logger.info("Schemat bazy gotowy.")
