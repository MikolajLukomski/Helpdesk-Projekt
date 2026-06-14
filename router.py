"""
router.py – wszystkie endpointy aplikacji Helpdesk.

Zasady bezpieczeństwa (numery = wymagania):
  [1]  Rate limiting 5/15min per IP przy logowaniu (slowapi)
  [2]  Wyłącznie zapytania parametryzowane – ZAKAZ konkatenacji SQL
  [3]  bcrypt cost >= 12 – ZAKAZ porównania plaintext
  [4]  Wyrównanie czasu odpowiedzi – obrona przed timing oracle
  [5]  Jednolity komunikat błędu logowania – zakaz user enumeration
  [6]  JWT wyłącznie w cookie HttpOnly – zakaz localStorage
  [7]  Logi: IP + wynik; sukces: + user_id; ZAKAZ logowania haseł
  [8]  ZAKAZ stack trace w odpowiedzi HTTP
  [9]  asyncio.sleep() zamiast time.sleep() – nie blokujemy event loop
  [10] Blokada per IP, nie per konto
  [11] CSRF na każdym POST formularzu (itsdangerous)
  [12] Weryfikacja roli po stronie serwera – frontend tylko prezentacja
  [13] user_id WYŁĄCZNIE z JWT – nigdy z request body
"""

import asyncio
import logging
import time
import uuid
from typing import Annotated, Optional

import aiosqlite
import bcrypt
from fastapi import APIRouter, Cookie, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from joserfc.errors import JoseError
from slowapi import Limiter
from slowapi.util import get_remote_address

from db import get_db
from tokens import (
    create_access_token,
    decode_access_token,
    generate_csrf_token,
    set_auth_cookie,
    verify_csrf_token,
)

logger = logging.getLogger("helpdesk.router")
router = APIRouter()
templates = Jinja2Templates(directory="templates")
limiter = Limiter(key_func=get_remote_address)

MIN_RESPONSE_TIME = 0.5  # sekundy – ochrona timing oracle [4]
_DUMMY_HASH = bcrypt.hashpw(b"dummy", bcrypt.gensalt(rounds=12))  # dummy do [4]

_ALLOWED_STATUSES   = {"OPEN", "IN_PROGRESS", "CLOSED"}
_ALLOWED_PRIORITIES = {"LOW", "MEDIUM", "HIGH"}


# ══════════════════════════════════════════════════════════════════════════════
#  POMOCNICZE
# ══════════════════════════════════════════════════════════════════════════════

def _get_current_user(access_token: Optional[str]) -> tuple[str, str]:
    """Dekoduje JWT z HttpOnly cookie → (user_id, role). Rzuca 401 przy braku/błędzie."""
    if not access_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Wymagane uwierzytelnienie")
    try:
        payload = decode_access_token(access_token)
        return payload["sub"], payload["role"]
    except (JoseError, KeyError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Sesja wygasła lub token nieprawidłowy")


async def _log_attempt(db: aiosqlite.Connection, ip: str,
                       success: bool, user_id: Optional[str]) -> None:
    """Zapis do login_log. Błąd zapisu nie przerywa operacji [Fail Secure]."""
    try:
        await db.execute(
            "INSERT INTO login_log (ip, success, user_id) VALUES (?, ?, ?)",
            (ip, int(success), user_id),  # [2]
        )
        await db.commit()
        if success:
            logger.info("LOGIN_SUCCESS ip=%s user_id=%s", ip, user_id)  # [7]
        else:
            logger.warning("LOGIN_FAILURE ip=%s", ip)  # [7]
    except Exception:
        logger.exception("Błąd zapisu login_log ip=%s", ip)


# ══════════════════════════════════════════════════════════════════════════════
#  NAWIGACJA
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/")
async def root(access_token: Annotated[Optional[str], Cookie()] = None):
    if access_token:
        try:
            decode_access_token(access_token)
            return RedirectResponse(url="/dashboard", status_code=302)
        except Exception:
            pass
    return RedirectResponse(url="/login", status_code=302)


@router.get("/logout")
async def logout():
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie("access_token", path="/")
    return resp


# ══════════════════════════════════════════════════════════════════════════════
#  AUTH – logowanie
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@router.post("/login")
@limiter.limit("5/15minutes")  # [1][10]
async def login(
    request: Request,
    response: Response,
    email:    Annotated[str, Form()],
    password: Annotated[str, Form()],
):
    start     = time.monotonic()
    client_ip = get_remote_address(request)
    db        = None
    try:
        db = await get_db()

        # [2] Parametryzowane – email pochodzi od użytkownika
        async with db.execute(
            "SELECT id, password_hash, role FROM users WHERE email = ?", (email,)
        ) as cursor:
            row = await cursor.fetchone()

        # [3] bcrypt – ZAKAZ plaintext; limit 72B aby uniknąć ValueError
        password_bytes = password.encode("utf-8")[:72]
        if row:
            stored = row["password_hash"]
            if isinstance(stored, str):
                stored = stored.encode("utf-8")
            ok = bcrypt.checkpw(password_bytes, stored)
        else:
            bcrypt.checkpw(password_bytes, _DUMMY_HASH)  # [4] wyrównanie czasu
            ok = False

        # [4][9] Wyrównanie czasu – asyncio.sleep, nie time.sleep
        elapsed = time.monotonic() - start
        if elapsed < MIN_RESPONSE_TIME:
            await asyncio.sleep(MIN_RESPONSE_TIME - elapsed)

        if not ok or row is None:
            await _log_attempt(db, client_ip, success=False, user_id=None)
            # [5] Jednolity komunikat – brak konta i złe hasło → identyczna odpowiedź
            return templates.TemplateResponse(
                "login.html",
                {"request": request, "error": "Nieprawidłowy login lub hasło"},
                status_code=401,
            )

        user_id = row["id"]
        role    = row["role"]
        await _log_attempt(db, client_ip, success=True, user_id=user_id)  # [7]

        # [6] Token WYŁĄCZNIE w HttpOnly cookie
        token    = create_access_token(user_id=user_id, role=role)
        redirect = RedirectResponse(url="/dashboard", status_code=302)
        set_auth_cookie(redirect, token)
        return redirect

    except Exception:
        logger.exception("Błąd logowania ip=%s", client_ip)  # [8]
        elapsed = time.monotonic() - start
        if elapsed < MIN_RESPONSE_TIME:
            await asyncio.sleep(MIN_RESPONSE_TIME - elapsed)
        raise  # globalny handler w main.py zwróci 500 bez stack trace [8]
    finally:
        if db:
            await db.close()


# ══════════════════════════════════════════════════════════════════════════════
#  DASHBOARD
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard_page(
    request:      Request,
    access_token: Annotated[Optional[str], Cookie()] = None,
):
    try:
        user_id, role = _get_current_user(access_token)
    except HTTPException:
        return RedirectResponse(url="/login", status_code=302)

    db = await get_db()
    try:
        if role in ("admin", "operator"):
            async with db.execute(
                "SELECT status, COUNT(*) AS cnt FROM tickets GROUP BY status"
            ) as cur:
                rows = await cur.fetchall()
        else:
            async with db.execute(
                "SELECT status, COUNT(*) AS cnt FROM tickets WHERE created_by = ? GROUP BY status",
                (user_id,),
            ) as cur:
                rows = await cur.fetchall()
        stats = {r["status"]: r["cnt"] for r in rows}
    finally:
        await db.close()

    return templates.TemplateResponse("dashboard.html", {
        "request":          request,
        "role":             role,
        "active":           "dashboard",
        "open_count":       stats.get("OPEN", 0),
        "in_progress_count": stats.get("IN_PROGRESS", 0),
        "closed_count":     stats.get("CLOSED", 0),
    })


# ══════════════════════════════════════════════════════════════════════════════
#  TICKETS – lista i tworzenie
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/tickets", response_class=HTMLResponse)
async def tickets_page(
    request:       Request,
    status_filter: Annotated[Optional[str], Query(alias="status")] = None,
    access_token:  Annotated[Optional[str], Cookie()] = None,
):
    try:
        user_id, role = _get_current_user(access_token)
    except HTTPException:
        return RedirectResponse(url="/login", status_code=302)

    # Walidacja parametru query – zakaz dowolnych wartości [12]
    if status_filter not in _ALLOWED_STATUSES:
        status_filter = None

    db = await get_db()
    try:
        is_staff = role in ("admin", "operator")
        base_sql = """
            SELECT t.id, t.title, t.priority, t.status,
                   t.created_at, u.email AS author
            FROM   tickets t
            JOIN   users   u ON u.id = t.created_by
        """
        if is_staff:
            if status_filter:
                sql    = base_sql + " WHERE t.status = ? ORDER BY t.created_at DESC LIMIT 200"
                params = (status_filter,)
            else:
                sql    = base_sql + " ORDER BY t.created_at DESC LIMIT 200"
                params = ()
        else:
            if status_filter:
                sql    = base_sql + " WHERE t.created_by = ? AND t.status = ? ORDER BY t.created_at DESC LIMIT 200"
                params = (user_id, status_filter)
            else:
                sql    = base_sql + " WHERE t.created_by = ? ORDER BY t.created_at DESC LIMIT 200"
                params = (user_id,)

        async with db.execute(sql, params) as cur:
            tickets = [dict(r) for r in await cur.fetchall()]
    finally:
        await db.close()

    active = "open" if status_filter == "OPEN" else "tickets"
    return templates.TemplateResponse("tickets.html", {
        "request":       request,
        "role":          role,
        "active":        active,
        "tickets":       tickets,
        "status_filter": status_filter,
        "csrf_token":    generate_csrf_token(user_id),  # [11]
    })


@router.post("/tickets")
@limiter.limit("20/hour")
async def create_ticket(
    request:     Request,
    title:       Annotated[str, Form(min_length=1, max_length=200)],
    description: Annotated[str, Form(min_length=1, max_length=5000)],
    priority:    Annotated[str, Form()] = "MEDIUM",
    csrf_token:  Annotated[str, Form()] = "",
    access_token: Annotated[Optional[str], Cookie()] = None,
):
    user_id, _role = _get_current_user(access_token)  # [13]

    if not verify_csrf_token(csrf_token, user_id):  # [11]
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Nieprawidłowy token CSRF. Odśwież stronę.")

    if priority not in _ALLOWED_PRIORITIES:  # [12] walidacja po stronie serwera
        raise HTTPException(status_code=422, detail="Nieprawidłowy priorytet")

    ticket_id = str(uuid.uuid4())
    db = await get_db()
    try:
        await db.execute(  # [2]
            "INSERT INTO tickets (id, title, description, priority, status, created_by)"
            " VALUES (?, ?, ?, ?, 'OPEN', ?)",
            (ticket_id, title, description, priority, user_id),
        )
        await db.commit()
    finally:
        await db.close()

    logger.info("TICKET_CREATED ticket_id=%s user_id=%s priority=%s",
                ticket_id, user_id, priority)
    return RedirectResponse(url="/tickets", status_code=302)  # PRG


# ══════════════════════════════════════════════════════════════════════════════
#  TICKET – szczegóły, zmiana statusu, edycja
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/tickets/{ticket_id}", response_class=HTMLResponse)
async def ticket_detail(
    request:    Request,
    ticket_id:  str,
    access_token: Annotated[Optional[str], Cookie()] = None,
):
    try:
        user_id, role = _get_current_user(access_token)
    except HTTPException:
        return RedirectResponse(url="/login", status_code=302)

    db = await get_db()
    try:
        async with db.execute(  # [2] ticket_id pochodzi z URL, ale i tak parametryzowane
            """
            SELECT t.id, t.title, t.description, t.priority, t.status,
                   t.created_at, t.updated_at, t.created_by,
                   u.email   AS author,
                   t.assigned_to,
                   op.email  AS operator_email
            FROM   tickets t
            JOIN   users   u  ON u.id  = t.created_by
            LEFT JOIN users op ON op.id = t.assigned_to
            WHERE  t.id = ?
            """,
            (ticket_id,),
        ) as cur:
            row = await cur.fetchone()
    finally:
        await db.close()

    if not row:
        raise HTTPException(status_code=404, detail="Zgłoszenie nie istnieje")

    ticket = dict(row)

    # [12] Użytkownik widzi tylko swoje zgłoszenia
    if role == "user" and ticket["created_by"] != user_id:
        raise HTTPException(status_code=403, detail="Brak dostępu")

    return templates.TemplateResponse("ticket_detail.html", {
        "request":    request,
        "role":       role,
        "active":     "tickets",
        "ticket":     ticket,
        "csrf_token": generate_csrf_token(user_id),  # [11]
    })


@router.post("/tickets/{ticket_id}/status")
async def update_status(
    request:    Request,
    ticket_id:  str,
    new_status: Annotated[str, Form()],
    csrf_token: Annotated[str, Form()],
    access_token: Annotated[Optional[str], Cookie()] = None,
):
    user_id, role = _get_current_user(access_token)  # [13]

    if role not in ("admin", "operator"):  # [12]
        raise HTTPException(status_code=403, detail="Brak uprawnień")

    if not verify_csrf_token(csrf_token, user_id):  # [11]
        raise HTTPException(status_code=403, detail="Nieprawidłowy token CSRF")

    if new_status not in _ALLOWED_STATUSES:  # [12]
        raise HTTPException(status_code=422, detail="Nieprawidłowy status")

    db = await get_db()
    try:
        async with db.execute(
            "SELECT id FROM tickets WHERE id = ?", (ticket_id,)
        ) as cur:
            if not await cur.fetchone():
                raise HTTPException(status_code=404, detail="Zgłoszenie nie istnieje")

        if new_status == "IN_PROGRESS":
            # Przypisz operatora który przyjmuje zgłoszenie [13]
            await db.execute(
                "UPDATE tickets SET status = ?, assigned_to = ?,"
                " updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?",
                (new_status, user_id, ticket_id),
            )
        else:
            await db.execute(
                "UPDATE tickets SET status = ?,"
                " updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?",
                (new_status, ticket_id),
            )
        await db.commit()
    finally:
        await db.close()

    logger.info("TICKET_STATUS ticket_id=%s status=%s user_id=%s",
                ticket_id, new_status, user_id)
    return RedirectResponse(url=f"/tickets/{ticket_id}", status_code=302)


@router.post("/tickets/{ticket_id}/edit")
async def edit_ticket(
    request:     Request,
    ticket_id:   str,
    title:       Annotated[str, Form(min_length=1, max_length=200)],
    description: Annotated[str, Form(min_length=1, max_length=5000)],
    priority:    Annotated[str, Form()],
    csrf_token:  Annotated[str, Form()],
    access_token: Annotated[Optional[str], Cookie()] = None,
):
    user_id, role = _get_current_user(access_token)  # [13]

    if role != "admin":  # [12]
        raise HTTPException(status_code=403, detail="Tylko admin może edytować zgłoszenia")

    if not verify_csrf_token(csrf_token, user_id):  # [11]
        raise HTTPException(status_code=403, detail="Nieprawidłowy token CSRF")

    if priority not in _ALLOWED_PRIORITIES:  # [12]
        raise HTTPException(status_code=422, detail="Nieprawidłowy priorytet")

    db = await get_db()
    try:
        async with db.execute(
            "SELECT id FROM tickets WHERE id = ?", (ticket_id,)
        ) as cur:
            if not await cur.fetchone():
                raise HTTPException(status_code=404, detail="Zgłoszenie nie istnieje")

        await db.execute(  # [2]
            "UPDATE tickets SET title = ?, description = ?, priority = ?,"
            " updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?",
            (title, description, priority, ticket_id),
        )
        await db.commit()
    finally:
        await db.close()

    logger.info("TICKET_EDITED ticket_id=%s admin_id=%s", ticket_id, user_id)
    return RedirectResponse(url=f"/tickets/{ticket_id}", status_code=302)
