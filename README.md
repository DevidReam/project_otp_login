# Access OTP Login - Flask localhost

This converts the sample Access/VBA login flow to a Python Flask web app running on localhost.

## Run

```powershell
cd D:\project_otp_login
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python app.py
```

Open http://127.0.0.1:5000.

The default `OTP_DELIVERY=console` prints the generated OTP in the Flask terminal. This is for local development only.
Set `OTP_DELIVERY=email` or `OTP_DELIVERY=sms` and configure the matching environment variables to use real delivery.

Check whether the PlasGate variables are loaded without printing the secret values:

```powershell
python check_plasgate_config.py
```

The `.env` file must be in `D:\project_otp_login` and should contain `OTP_DELIVERY=sms`,
`PLASGATE_PRIVATE_KEY=...`, `PLASGATE_SECRET_KEY=...`, and an approved
`PLASGATE_SENDER_ID=...`. Restart the Flask server after changing `.env`.

## Data migration

By default, the app reads migrated users from `data\DbLogin_OTP.sqlite3`. Create or refresh it with:

```powershell
python migrate_access_to_sqlite.py
```

The migration copies `tblUsers` and hashes the source passwords. Set `DATABASE_BACKEND=access` and `ACCESS_DB_PATH` to use the original Access database directly.

For production, move OTP state to server-side storage/Redis and protect the deployed service behind HTTPS. Access-backend compatibility uses the source table's existing plaintext password field; SQLite migration stores password hashes.

## Manage SQLite users

List users (password hashes are never displayed):

```powershell
python manage_users.py list
```

Add a user:

```powershell
python manage_users.py add --username newuser --phone "012345678" --email "user@example.com"
```

Omit `--password` to enter it at a hidden prompt.

Use `--inactive` if the account should be created disabled.

Reset an existing user's password:

```powershell
python manage_users.py reset-password --username admin
```

Omit `--password` to enter the new password at a hidden prompt. The command updates
`PasswordHash`; it does not edit the password in the Access database or store plaintext.

## Web password reset

The login page includes **Forgot Password**. The reset page offers:

- verification using the existing password, or
- OTP verification through the registered phone or email.

After authorization, the user enters and confirms a new password of at least 8 characters.

## Security configuration

Set a unique `FLASK_SECRET_KEY` of at least 32 characters in `.env`; the application refuses
missing, placeholder, or short signing keys. `MAX_OTP_ATTEMPTS` limits incorrect OTP entries
for a challenge (the default is 5). Access-backend startup migrates existing plaintext
`UserPassword` values to `PasswordHash` once, then clears the plaintext source field.
