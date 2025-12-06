import os
import pytest
from flask import current_app
from werkzeug.security import check_password_hash
from app import create_app, db
from app.models import User
from app.utils import encrypt_bio, decrypt_bio

# -----------------------------
# Fixtures
# -----------------------------
@pytest.fixture
def app():
    # Set env vars for testing
    os.environ['PASSWORD_PEPPER'] = 'testpepper123!'
    os.environ['CRYPTO_KEY'] = 'oC-cDqv0s6ayrc2Z3DH5QOCJwQqQ1sM2z6nhXwz2_UA='  # 32-byte Fernet key
    app = create_app()
    app.config.update(TESTING=True)
    yield app

@pytest.fixture
def client(app):
    return app.test_client()

@pytest.fixture
def init_db(app):
    with app.app_context():
        db.drop_all()
        db.create_all()
        yield db
        db.session.remove()
        db.drop_all()

# -----------------------------
# Tests
# -----------------------------
def test_encrypt_decrypt_bio(app):
    """Test that encryption and decryption of bios works correctly."""
    with app.app_context():
        original = "This is a test biography <b>with HTML</b>"
        token = encrypt_bio(original)
        assert token != original  # Encrypted string should differ
        recovered = decrypt_bio(token)
        assert recovered == original  # Decrypted correctly

def test_registration_stores_encrypted_bio(client, init_db):
    """Check that user bios are stored encrypted in the database."""
    resp = client.post("/register", data={
        "username": "crypto_test@example.com",
        "password": "Str0ngPass!23",
        "bio": "Encrypted bio content"
    }, follow_redirects=True)

    user = User.query.filter_by(username="crypto_test@example.com").first()
    assert user is not None
    # Stored bio should not be plaintext
    assert user.bio != "Encrypted bio content"
    # Decryption should recover original
    from app.utils import decrypt_bio
    assert decrypt_bio(user.bio) == "Encrypted bio content"

def test_login_requires_pepper(client, init_db, app):
    """Ensure password pepper is required for login."""
    from werkzeug.security import generate_password_hash
    pepper = app.config.get("PASSWORD_PEPPER", "")
    hashed = generate_password_hash("MySecret123!" + pepper)
    user = User(username="pepper@example.com", password=hashed, role="user", bio="Bio")
    db.session.add(user)
    db.session.commit()

    # Correct password with pepper should login
    resp = client.post("/login", data={"username": "pepper@example.com", "password": "MySecret123!"}, follow_redirects=True)
    assert b"Login successful" in resp.data

    # Incorrect password without pepper fails
    resp2 = client.post("/login", data={"username": "pepper@example.com", "password": "MySecret123!wrong"}, follow_redirects=True)
    assert b"Invalid username or password" in resp2.data

def test_decrypt_bio_fails_safely(monkeypatch):
    """Ensure decrypt_bio fails safely when CRYPTO_KEY missing or token invalid."""
    # Remove CRYPTO_KEY
    monkeypatch.setenv("CRYPTO_KEY", "")
    from app.utils import decrypt_bio
    result = decrypt_bio("anytoken")
    assert result == "[bio unavailable]"

    # Provide bad token
    monkeypatch.setenv("CRYPTO_KEY", "oC-cDqv0s6ayrc2Z3DH5QOCJwQqQ1sM2z6nhXwz2_UA=")
    result2 = decrypt_bio("invalid-token")
    assert result2 == "[bio unavailable]"

def test_secrets_not_exposed(client, init_db):
    """Ensure PASSWORD_PEPPER and CRYPTO_KEY are never sent to the client."""
    resp = client.get("/")
    body = resp.data.decode("utf-8")
    assert "PASSWORD_PEPPER" not in body
    assert "CRYPTO_KEY" not in body
