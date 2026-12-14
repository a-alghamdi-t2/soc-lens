"""Users, email links (invites and password resets) and sessions, stored in PostgreSQL.

Passwords are hashed with argon2. Link and session secrets are random; we store only their sha256,
so someone reading the database cannot sign in or use a link.
"""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from psycopg.types.json import Jsonb

PAGES = ["dashboard", "alerts", "incidents", "events", "devices", "actions", "changelog", "database"]
# Settings: view_settings opens the Settings pages read-only; each settings_* lets you change one section.
SETTINGS_ABILITIES = {"collection": "settings_collection", "event_types": "settings_event_types",
                      "incidents": "settings_incidents",
                      "health": "settings_health", "agent": "settings_agent",
                      "actions": "settings_actions", "notifications": "settings_notifications"}
ABILITIES = ["view_settings", *SETTINGS_ABILITIES.values(), "device_memory",
             "request_actions", "approve_actions", "close_alerts", "manage_incidents", "incident_emails"]
NEW_USER_PAGES = ["dashboard", "alerts", "incidents", "events"]

MIN_PASSWORD = 12
MAX_FAILED_LOGINS = 5
LOCK_MINUTES = 15
SESSION_HOURS = 12
LINK_HOURS = {"invite": 48, "reset": 2}

_hasher = PasswordHasher()
_DUMMY_HASH = _hasher.hash("not a real password")  # so an unknown email takes as long as a wrong password


class UserError(ValueError):
    """Something the person can fix; the message is shown on screen."""


@dataclass
class User:
    id: int
    email: str
    name: str
    is_admin: bool
    pages: list[str]
    abilities: list[str]
    disabled: bool
    created_at: datetime
    created_by: str
    last_login_at: datetime | None
    email_incidents: bool = True
    email_weekly: bool = True

    def can_open(self, page: str) -> bool:
        return self.is_admin or page in self.pages

    def can(self, ability: str) -> bool:
        return self.is_admin or ability in self.abilities

    def sees_settings(self) -> bool:
        """View rights, or the right to change any section (which includes seeing it)."""
        return self.is_admin or any(a == "view_settings" or a in SETTINGS_ABILITIES.values() for a in self.abilities)

    def public(self) -> dict:
        """What the browser gets. An admin is shown with every page and ability."""
        return {
            "id": self.id, "email": self.email, "name": self.name, "is_admin": self.is_admin,
            "pages": PAGES if self.is_admin else [p for p in PAGES if p in self.pages],
            "abilities": ABILITIES if self.is_admin else [a for a in ABILITIES if a in self.abilities],
            "disabled": self.disabled,
            "created_at": self.created_at.isoformat(), "created_by": self.created_by,
            "last_login_at": self.last_login_at.isoformat() if self.last_login_at else None,
            "email_incidents": self.email_incidents, "email_weekly": self.email_weekly,
        }


_USER_COLS = ("id, email, name, is_admin, pages, abilities, disabled, created_at, created_by, last_login_at, "
              "email_incidents, email_weekly")


def _user(row) -> User | None:
    return User(*row) if row else None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _sha(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def normal_email(email: str) -> str:
    email = (email or "").strip().lower()
    if "@" not in email or email.startswith("@") or email.endswith("@") or " " in email or len(email) > 254:
        raise UserError("Enter a valid email address.")
    return email


def check_password(password: str) -> None:
    if len(password or "") < MIN_PASSWORD:
        raise UserError(f"Use at least {MIN_PASSWORD} characters.")
    if len(password) > 256:
        raise UserError("That password is too long.")


def log_change(conn: psycopg.Connection, key: str, old, new, by: str) -> None:
    """User changes go to the same change log as settings (table settings_changes)."""
    conn.execute(
        "INSERT INTO settings_changes (key, old_value, new_value, changed_by) VALUES (%s, %s, %s, %s)",
        (key, Jsonb(old) if old is not None else None, Jsonb(new), by),
    )


def show_names(conn: psycopg.Connection, items: list[dict], fields: tuple[str, ...]) -> None:
    """History stores people by email; pages show their name (e.g. "Abdulmohsen"). 'agent' and unknown
    emails (a deleted user without a name) stay as they are."""
    names = {e: n for e, n in conn.execute("SELECT email, name FROM users").fetchall() if n}
    for item in items:
        for f in fields:
            if item.get(f) in names:
                item[f] = names[item[f]]


# ---------- users ----------

def get_user(conn: psycopg.Connection, user_id: int) -> User | None:
    return _user(conn.execute(f"SELECT {_USER_COLS} FROM users WHERE id = %s", (user_id,)).fetchone())


def find_user(conn: psycopg.Connection, email: str) -> User | None:
    return _user(conn.execute(f"SELECT {_USER_COLS} FROM users WHERE email = %s", (email.strip().lower(),)).fetchone())


def list_users(conn: psycopg.Connection) -> list[User]:
    return [User(*r) for r in conn.execute(f"SELECT {_USER_COLS} FROM users ORDER BY is_admin DESC, created_at")]


def has_admin(conn: psycopg.Connection) -> bool:
    return conn.execute("SELECT EXISTS (SELECT 1 FROM users WHERE is_admin AND NOT disabled)").fetchone()[0]


def create_user(conn: psycopg.Connection, email: str, password: str, *, name: str = "", is_admin: bool = False,
                created_by: str, pages: list[str] | None = None) -> User:
    email = normal_email(email)
    check_password(password)
    if find_user(conn, email):
        raise UserError("There is already a user with that email.")
    row = conn.execute(
        f"INSERT INTO users (email, name, password_hash, is_admin, pages, created_by) VALUES (%s, %s, %s, %s, %s, %s) "
        f"RETURNING {_USER_COLS}",
        (email, name.strip()[:100], _hasher.hash(password), is_admin, pages or NEW_USER_PAGES, created_by),
    ).fetchone()
    log_change(conn, f"user:{email}", None, {"created": True, "is_admin": is_admin}, created_by)
    return User(*row)


def bootstrap_admin(conn: psycopg.Connection, email: str | None, password: str | None) -> User | None:
    """Create the first admin from .env, only while there is no admin. Later runs do nothing,
    so changing WEB_ADMIN_PASSWORD afterwards has no effect (change it in the app)."""
    if not email or not password or has_admin(conn):
        return None
    with conn.transaction():
        existing = find_user(conn, email)
        if existing:  # a non-admin with that email: make them admin, keep their password
            conn.execute("UPDATE users SET is_admin = true, disabled = false WHERE id = %s", (existing.id,))
            log_change(conn, f"user:{existing.email}", {"is_admin": False}, {"is_admin": True}, ".env")
            return get_user(conn, existing.id)
        return create_user(conn, email, password, name="Admin", is_admin=True, created_by=".env")


def sign_in(conn: psycopg.Connection, email: str, password: str) -> User:
    """Check email and password. Five wrong passwords in a row lock the account for 15 minutes."""
    email = (email or "").strip().lower()
    row = conn.execute(
        "SELECT id, password_hash, disabled, locked_until FROM users WHERE email = %s", (email,)
    ).fetchone()
    if not row:
        try:
            _hasher.verify(_DUMMY_HASH, password or "x")
        except VerificationError:
            pass
        raise UserError("Email or password is wrong.")
    user_id, password_hash, disabled, locked_until = row
    if locked_until and locked_until > _now():
        raise UserError("Too many wrong passwords. Try again in a few minutes.")
    try:
        _hasher.verify(password_hash, password or "")
    except (VerificationError, InvalidHashError):
        failed = conn.execute(
            "UPDATE users SET failed_logins = failed_logins + 1 WHERE id = %s RETURNING failed_logins", (user_id,)
        ).fetchone()[0]
        if failed >= MAX_FAILED_LOGINS:
            conn.execute("UPDATE users SET failed_logins = 0, locked_until = %s WHERE id = %s",
                         (_now() + timedelta(minutes=LOCK_MINUTES), user_id))
        raise UserError("Email or password is wrong.")
    if disabled:
        raise UserError("This account is turned off. Ask your admin.")
    if _hasher.check_needs_rehash(password_hash):
        conn.execute("UPDATE users SET password_hash = %s WHERE id = %s", (_hasher.hash(password), user_id))
    conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = now() WHERE id = %s", (user_id,))
    return get_user(conn, user_id)


def set_password(conn: psycopg.Connection, user_id: int, password: str) -> None:
    """New password; every signed-in browser of this user is signed out."""
    check_password(password)
    conn.execute(
        "UPDATE users SET password_hash = %s, password_changed_at = now(), failed_logins = 0, locked_until = NULL WHERE id = %s",
        (_hasher.hash(password), user_id),
    )
    conn.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))


def change_password(conn: psycopg.Connection, user: User, current: str, new: str) -> None:
    password_hash = conn.execute("SELECT password_hash FROM users WHERE id = %s", (user.id,)).fetchone()[0]
    try:
        _hasher.verify(password_hash, current or "")
    except (VerificationError, InvalidHashError):
        raise UserError("Your current password is wrong.") from None
    set_password(conn, user.id, new)
    log_change(conn, f"user:{user.email}", None, {"password": "changed"}, user.email)


def update_user(conn: psycopg.Connection, admin: User, user_id: int, *, is_admin: bool | None = None,
                pages: list[str] | None = None, abilities: list[str] | None = None,
                disabled: bool | None = None, name: str | None = None) -> User:
    """An admin changes someone's access. Admins cannot remove their own admin or turn themselves off,
    so there is always at least one admin."""
    user = get_user(conn, user_id)
    if not user:
        raise UserError("No such user.")
    if user.id == admin.id and (is_admin is False or disabled is True):
        raise UserError("You cannot remove your own admin or turn off your own account.")
    old, new = {}, {}
    sets, args = [], []

    def change(column, value, current):
        if value is not None and value != current:
            old[column], new[column] = current, value
            sets.append(f"{column} = %s")
            args.append(value)

    if pages is not None:
        bad = set(pages) - set(PAGES)
        if bad:
            raise UserError(f"Unknown page: {', '.join(sorted(bad))}")
        pages = [p for p in PAGES if p in pages]
    if abilities is not None:
        bad = set(abilities) - set(ABILITIES)
        if bad:
            raise UserError(f"Unknown ability: {', '.join(sorted(bad))}")
        abilities = [a for a in ABILITIES if a in abilities]
    change("is_admin", is_admin, user.is_admin)
    change("pages", pages, user.pages)
    change("abilities", abilities, user.abilities)
    change("disabled", disabled, user.disabled)
    change("name", name.strip()[:100] if name is not None else None, user.name)
    if sets:
        with conn.transaction():
            conn.execute(f"UPDATE users SET {', '.join(sets)} WHERE id = %s", (*args, user.id))
            if disabled:
                conn.execute("DELETE FROM sessions WHERE user_id = %s", (user.id,))
            log_change(conn, f"user:{user.email}", old, new, admin.email)
    return get_user(conn, user.id)


def delete_user(conn: psycopg.Connection, admin: User, user_id: int) -> None:
    """An admin deletes someone. Not yourself, so an admin always stays. History keeps the person's name
    (it is stored as text), and their sign-ins end with them (sessions are removed with the user)."""
    user = get_user(conn, user_id)
    if not user:
        raise UserError("No such user.")
    if user.id == admin.id:
        raise UserError("You cannot delete your own account.")
    with conn.transaction():
        conn.execute("DELETE FROM users WHERE id = %s", (user.id,))
        log_change(conn, f"user:{user.email}", {"name": user.name, "is_admin": user.is_admin}, {"deleted": True}, admin.email)


def set_email_choices(conn: psycopg.Connection, user: User, alerts: bool | None, weekly: bool | None) -> User:
    """A person's own choice to get (or not) alert emails and the weekly report."""
    old = {"email_incidents": user.email_incidents, "email_weekly": user.email_weekly}
    new = {"email_incidents": user.email_incidents if alerts is None else alerts,
           "email_weekly": user.email_weekly if weekly is None else weekly}
    if new != old:
        conn.execute("UPDATE users SET email_incidents = %s, email_weekly = %s WHERE id = %s",
                     (new["email_incidents"], new["email_weekly"], user.id))
        log_change(conn, f"user:{user.email}", old, new, user.email)
    return get_user(conn, user.id)


# ---------- email links ----------

@dataclass
class Link:
    id: int
    kind: str
    email: str
    created_by: str
    created_at: datetime
    expires_at: datetime

    def public(self) -> dict:
        return {"id": self.id, "kind": self.kind, "email": self.email, "created_by": self.created_by,
                "created_at": self.created_at.isoformat(), "expires_at": self.expires_at.isoformat()}


def create_link(conn: psycopg.Connection, kind: str, email: str, created_by: str) -> tuple[Link, str]:
    """Make an invite or reset link; returns it and its secret (which goes only into the email).
    Older unused links for the same email stop working."""
    email = normal_email(email)
    user = find_user(conn, email)
    if kind == "invite" and user:
        raise UserError("That person already has an account. Send a password reset instead.")
    if kind == "reset" and not user:
        raise UserError("No user with that email.")
    secret = secrets.token_urlsafe(32)
    with conn.transaction():
        conn.execute("UPDATE invites SET revoked_at = now() WHERE email = %s AND used_at IS NULL AND revoked_at IS NULL", (email,))
        row = conn.execute(
            "INSERT INTO invites (kind, email, token_hash, created_by, expires_at) VALUES (%s, %s, %s, %s, %s) "
            "RETURNING id, kind, email, created_by, created_at, expires_at",
            (kind, email, _sha(secret), created_by, _now() + timedelta(hours=LINK_HOURS[kind])),
        ).fetchone()
        log_change(conn, f"user:{email}", None, {kind: "sent"}, created_by)
    return Link(*row), secret


def open_link(conn: psycopg.Connection, secret: str) -> Link:
    """The link from the email, if it still works."""
    row = conn.execute(
        "SELECT id, kind, email, created_by, created_at, expires_at, used_at, revoked_at FROM invites WHERE token_hash = %s",
        (_sha(secret or ""),),
    ).fetchone()
    if not row or row[6] or row[7]:
        raise UserError("This link has already been used or was replaced. Ask your admin for a new one.")
    if row[5] <= _now():
        raise UserError("This link has expired. Ask your admin for a new one.")
    return Link(*row[:6])


def use_link(conn: psycopg.Connection, secret: str, password: str, name: str = "") -> User:
    """Invite: create the account. Reset: set the new password. Either way the link stops working."""
    with conn.transaction():
        link = open_link(conn, secret)
        check_password(password)
        conn.execute("UPDATE invites SET used_at = now() WHERE id = %s", (link.id,))
        if link.kind == "invite":
            user = create_user(conn, link.email, password, name=name, created_by=link.created_by)
        else:
            user = find_user(conn, link.email)
            if not user:
                raise UserError("This account no longer exists.")
            set_password(conn, user.id, password)
            log_change(conn, f"user:{user.email}", None, {"password": "reset"}, user.email)
        if user.disabled:
            raise UserError("This account is turned off. Ask your admin.")
    return user


def pending_links(conn: psycopg.Connection) -> list[Link]:
    return [Link(*r) for r in conn.execute(
        "SELECT id, kind, email, created_by, created_at, expires_at FROM invites "
        "WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > now() ORDER BY created_at DESC")]


def revoke_link(conn: psycopg.Connection, link_id: int, by: str) -> None:
    row = conn.execute("UPDATE invites SET revoked_at = now() WHERE id = %s AND used_at IS NULL AND revoked_at IS NULL "
                       "RETURNING email, kind", (link_id,)).fetchone()
    if not row:
        raise UserError("That link is already used or cancelled.")
    log_change(conn, f"user:{row[0]}", None, {row[1]: "cancelled"}, by)


# ---------- sessions ----------

def start_session(conn: psycopg.Connection, user_id: int) -> str:
    """Returns the secret for the cookie. Also clears expired sessions."""
    secret = secrets.token_urlsafe(32)
    conn.execute("DELETE FROM sessions WHERE expires_at < now()")
    conn.execute("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (%s, %s, %s)",
                 (_sha(secret), user_id, _now() + timedelta(hours=SESSION_HOURS)))
    return secret


def session_user(conn: psycopg.Connection, secret: str | None) -> User | None:
    if not secret:
        return None
    row = conn.execute(
        f"SELECT {', '.join('u.' + c for c in _USER_COLS.split(', '))} FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = %s AND s.expires_at > now() AND NOT u.disabled",
        (_sha(secret),),
    ).fetchone()
    if row:
        conn.execute("UPDATE sessions SET last_seen_at = now() WHERE token_hash = %s", (_sha(secret),))
    return _user(row)


def end_session(conn: psycopg.Connection, secret: str | None) -> None:
    if secret:
        conn.execute("DELETE FROM sessions WHERE token_hash = %s", (_sha(secret),))
