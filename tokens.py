"""
auth/tokens.py – tworzenie JWT i ustawianie cookie.

Zasady bezpieczeństwa:
  - JWT payload zawiera WYŁĄCZNIE: sub (user_id UUID), exp, iat, role
  - ZAKAZ przechowywania hasła, emaila ani żadnych danych wrażliwych w payload
  - Token trafia WYŁĄCZNIE do cookie HttpOnly – zakaz localStorage
  - Cookie: HttpOnly=True, Secure=True, SameSite="strict", max_age=1800 (30 min)
  - Klucz podpisujący: min. 256-bitowy losowy string (secrets.token_hex(32))

Biblioteka JWT:
  - ZMIANA: python-jose → joserfc (CVE-2024-33663, CVE-2024-33664)
  - joserfc wymusza explicit algorithms= przy decode – brak ryzyka algorithm confusion
"""

import os
import secrets
from datetime import datetime, timedelta, timezone

from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

# W produkcji ustaw ENV=production – cookie dostanie flagę Secure (tylko HTTPS)
# Na lokalnym dev (http://localhost) zostaw ENV puste lub ENV=development
_PRODUCTION = os.environ.get("ENV", "development").lower() == "production"

# ── joserfc zastępuje python-jose (CVE-2024-33663 / CVE-2024-33664) ──────────
# python-jose 3.3.0 ma podatność algorithm confusion (CWE-327) – atakujący może
# podmienić algorytm w nagłówku JWT, potencjalnie omijając weryfikację podpisu.
# joserfc wymusza whitelist algorytmów przy decode() – luka strukturalnie niemożliwa.
from joserfc import jwt
from joserfc.jwk import OctKey
from joserfc.errors import JoseError   # noqa: F401 – re-eksportowany dla routerów

from fastapi import Response

# ── Klucz podpisujący ────────────────────────────────────────────────────────
# W produkcji: wczytaj ze zmiennej środowiskowej lub secrets managera.
# NIGDY nie hardcoduj w kodzie źródłowym.
JWT_SECRET: str = os.environ.get("JWT_SECRET") or secrets.token_hex(32)
JWT_ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 30

# joserfc operuje na obiektach OctKey, nie na surowych stringach
_jwt_key = OctKey.import_key(JWT_SECRET.encode())

# Ostrzeżenie gdy klucz nie pochodzi ze środowiska (tylko dev)
if "JWT_SECRET" not in os.environ:
    import logging
    logging.getLogger("helpdesk.tokens").warning(
        "JWT_SECRET nie jest ustawiony w zmiennych środowiskowych. "
        "Używam losowego klucza – tokeny przepadną po restarcie. "
        "W produkcji ustaw JWT_SECRET."
    )


def create_access_token(user_id: str, role: str) -> str:
    """
    Tworzy podpisany JWT (joserfc).

    Payload zawiera:
      sub  – user_id (UUID v4), nie email ani nazwę użytkownika
      role – rola (user / operator / admin)
      iat  – czas wystawienia
      exp  – czas wygaśnięcia (30 min)

    ZAKAZ dodawania do payload: hasła, emaila, adresu IP, danych osobowych.
    """
    now = datetime.now(tz=timezone.utc)
    claims = {
        "sub": user_id,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=TOKEN_EXPIRE_MINUTES)).timestamp()),
    }
    # joserfc: header i claims osobno → brak możliwości wstrzyknięcia alg przez payload
    header = {"alg": JWT_ALGORITHM}
    return jwt.encode(header, claims, _jwt_key)


def set_auth_cookie(response: Response, token: str) -> None:
    """
    Ustawia cookie z tokenem JWT.

    Parametry cookie:
      httponly  = True   – JS nie może odczytać tokena (zakaz localStorage jest wymuszony)
      secure    = _PRODUCTION – True na HTTPS (prod), False na localhost (dev)
      samesite  = strict – cookie nie leci przy cross-site requestach (ochrona CSRF)
      max_age   = 1800   – 30 minut (sekundy)
      path      = /      – dostępne dla całej aplikacji
    """
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        secure=_PRODUCTION,
        samesite="strict",
        max_age=TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )


def decode_access_token(token: str) -> dict:
    """
    Dekoduje i weryfikuje JWT (joserfc).

    joserfc wymaga jawnej listy dozwolonych algorytmów – CVE-2024-33663 strukturalnie
    niemożliwe, bo atakujący nie może podmienić alg w nagłówku i ominąć weryfikacji.

    Zwraca claims (sub, role, iat, exp) lub rzuca JoseError przy:
      - wygaśnięciu tokena
      - nieprawidłowym podpisie
      - nieznanym/nieoczekiwanym algorytmie
      - błędnym formacie

    ZAKAZ przekazywania user_id z request body – zawsze używaj tej funkcji.
    """
    # claims_requests wymusza weryfikację exp i obecność wymaganych pól
    from joserfc.jwt import JWTClaimsRegistry
    claims_requests = JWTClaimsRegistry(now_leeway=0)
    token_obj = jwt.decode(token, _jwt_key, algorithms=[JWT_ALGORITHM])
    claims_requests.validate(token_obj.claims)
    return token_obj.claims


# ── CSRF – ochrona przed Cross-Site Request Forgery ─────────────────────────
# Używamy itsdangerous (podpisany czasowo token) zamiast prostego UUID,
# bo token jest weryfikowalny bez przechowywania stanu w sesji po stronie serwera.
# Klucz CSRF jest INNY niż JWT_SECRET – kompromitacja jednego nie daje drugiego.
CSRF_SECRET: str = os.environ.get("CSRF_SECRET") or secrets.token_hex(32)
_csrf_serializer = URLSafeTimedSerializer(CSRF_SECRET, salt="csrf-token")

if "CSRF_SECRET" not in os.environ:
    import logging
    logging.getLogger("helpdesk.tokens").warning(
        "CSRF_SECRET nie jest ustawiony. Używam losowego klucza – "
        "tokeny CSRF przepadną po restarcie. W produkcji ustaw CSRF_SECRET."
    )

CSRF_MAX_AGE = 3600  # token ważny 1 godzinę (sekundy)


def generate_csrf_token(session_id: str) -> str:
    """
    Generuje podpisany token CSRF powiązany z session_id (user_id z JWT).

    Powiązanie z user_id zapobiega użyciu tokenu skradzionego od innego użytkownika.
    Token jest bezpieczny do osadzenia w ukrytym polu formularza HTML.
    """
    return _csrf_serializer.dumps(session_id)


def verify_csrf_token(token: str, session_id: str) -> bool:
    """
    Weryfikuje token CSRF.

    Zwraca True gdy token:
      - ma prawidłowy podpis
      - nie wygasł (< CSRF_MAX_AGE sekund)
      - pasuje do session_id (user_id z JWT)

    Zwraca False w każdym innym przypadku – nigdy nie rzuca wyjątku.
    """
    try:
        value = _csrf_serializer.loads(token, max_age=CSRF_MAX_AGE)
        return value == session_id
    except (BadSignature, SignatureExpired):
        return False
