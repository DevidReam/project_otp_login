import argparse
import sqlite3
from pathlib import Path

import pyodbc
from werkzeug.security import generate_password_hash


BASE_DIR = Path(__file__).resolve().parent


def migrate(access_path: Path, sqlite_path: Path) -> int:
    access_path = access_path.resolve()
    sqlite_path = sqlite_path.resolve()

    with pyodbc.connect(
        r"Driver={Microsoft Access Driver (*.mdb, *.accdb)};DBQ="
        + str(access_path)
    ) as access:
        rows = access.cursor().execute(
            """
            SELECT UserID, Username, UserPassword, PhoneNumber, Email_Acc, IsActive
            FROM tblUsers
            """
        ).fetchall()

    sqlite_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(sqlite_path) as database:
        database.execute(
            """
            CREATE TABLE IF NOT EXISTS tblUsers (
                UserID INTEGER PRIMARY KEY,
                Username TEXT NOT NULL UNIQUE,
                PasswordHash TEXT NOT NULL,
                PhoneNumber TEXT,
                Email_Acc TEXT,
                IsActive INTEGER NOT NULL
            )
            """
        )
        database.execute("DELETE FROM tblUsers")
        database.executemany(
            """
            INSERT INTO tblUsers
                (UserID, Username, PasswordHash, PhoneNumber, Email_Acc, IsActive)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    row[0],
                    row[1],
                    generate_password_hash(str(row[2])),
                    row[3],
                    row[4],
                    1 if row[5] else 0,
                )
                for row in rows
            ],
        )
        database.commit()

    return len(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Copy tblUsers from Microsoft Access to SQLite."
    )
    parser.add_argument(
        "--access",
        type=Path,
        default=BASE_DIR / "DbLogin_OTP.accdb",
    )
    parser.add_argument(
        "--sqlite",
        type=Path,
        default=BASE_DIR / "data" / "DbLogin_OTP.sqlite3",
    )
    arguments = parser.parse_args()
    count = migrate(arguments.access, arguments.sqlite)
    print(f"Migrated {count} user rows to {arguments.sqlite.resolve()}")
