import argparse
import getpass
import os
import sqlite3
from pathlib import Path

from dotenv import load_dotenv
from werkzeug.security import generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

DEFAULT_DATABASE = Path(
    os.getenv("SQLITE_DB_PATH", str(BASE_DIR / "data" / "DbLogin_OTP.sqlite3"))
)


def connect(database_path):
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute(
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
    return connection


def list_users(database_path):
    with connect(database_path) as database:
        rows = database.execute(
            """
            SELECT UserID, Username, PhoneNumber, Email_Acc, IsActive
            FROM tblUsers
            ORDER BY UserID
            """
        ).fetchall()

    if not rows:
        print("No users found.")
        return
    print("UserID | Username | PhoneNumber | Email_Acc | IsActive")
    for row in rows:
        print(
            f"{row['UserID']} | {row['Username']} | "
            f"{row['PhoneNumber'] or ''} | {row['Email_Acc'] or ''} | "
            f"{bool(row['IsActive'])}"
        )


def add_user(database_path, username, password, phone, email, active):
    if not username or not password:
        raise ValueError("Username and password are required.")

    with connect(database_path) as database:
        try:
            cursor = database.execute(
                """
                INSERT INTO tblUsers
                    (Username, PasswordHash, PhoneNumber, Email_Acc, IsActive)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    username,
                    generate_password_hash(password),
                    phone or None,
                    email or None,
                    1 if active else 0,
                ),
            )
            database.commit()
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"Could not add user: {exc}") from exc
    print(f"Added user '{username}' (UserID {cursor.lastrowid}).")


def reset_password(database_path, username, password):
    if not username or not password:
        raise ValueError("Username and password are required.")

    with connect(database_path) as database:
        cursor = database.execute(
            """
            UPDATE tblUsers
            SET PasswordHash = ?
            WHERE Username = ?
            """,
            (generate_password_hash(password), username),
        )
        database.commit()

    if cursor.rowcount != 1:
        raise ValueError(f"User '{username}' was not found.")
    print(f"Password reset for '{username}'.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="List or add SQLite login users.")
    parser.add_argument(
        "--database",
        type=Path,
        default=DEFAULT_DATABASE,
        help="SQLite database path",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    subcommands.add_parser("list", help="List users without password hashes")

    add_parser = subcommands.add_parser("add", help="Add an active user")
    add_parser.add_argument("--username", required=True)
    add_parser.add_argument(
        "--password",
        help="Password; if omitted, you will be prompted without echo",
    )
    add_parser.add_argument("--phone")
    add_parser.add_argument("--email")
    add_parser.add_argument("--inactive", action="store_true")

    reset_parser = subcommands.add_parser(
        "reset-password", help="Reset an existing user's password"
    )
    reset_parser.add_argument("--username", required=True)
    reset_parser.add_argument(
        "--password",
        help="New password; if omitted, you will be prompted without echo",
    )

    arguments = parser.parse_args()
    if arguments.command == "list":
        list_users(arguments.database)
    elif arguments.command == "reset-password":
        try:
            password = arguments.password or getpass.getpass("New password: ")
            reset_password(arguments.database, arguments.username, password)
        except ValueError as exc:
            parser.error(str(exc))
    else:
        try:
            password = arguments.password or getpass.getpass("Password: ")
            add_user(
                arguments.database,
                arguments.username,
                password,
                arguments.phone,
                arguments.email,
                not arguments.inactive,
            )
        except ValueError as exc:
            parser.error(str(exc))
