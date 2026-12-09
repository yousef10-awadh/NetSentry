from uuid import uuid4

from app.core.security import (
    create_access_token,
    decode_access_token,
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    verify_password,
)


def test_password_hash_and_verification():
    password = "NetSentry-Test-Password-2026!"

    password_hash = hash_password(password)

    assert password_hash != password
    assert password_hash.startswith("$argon2id$")
    assert verify_password(password, password_hash)
    assert not verify_password(
        "incorrect-password",
        password_hash,
    )


def test_access_token_round_trip():
    user_id = uuid4()
    session_id = uuid4()

    token = create_access_token(
        user_id=user_id,
        session_id=session_id,
    )

    payload = decode_access_token(token)

    assert payload["sub"] == str(user_id)
    assert payload["sid"] == str(session_id)
    assert payload["type"] == "access"


def test_refresh_token_hashing():
    token = generate_refresh_token()

    token_hash = hash_refresh_token(token)

    assert len(token_hash) == 64
    assert token_hash != token
    assert token_hash == hash_refresh_token(token)
