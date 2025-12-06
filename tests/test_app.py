import pytest
from app import create_app, db
from app.models import User
from werkzeug.security import check_password_hash
from flask import url_for


@pytest.fixture
def app():
    app = create_app()
    app.config.update({
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,  # Disable CSRF for testing
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
    })
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def runner(app):
    return app.test_cli_runner()


# ------------------- Registration & Bio -------------------
def test_registration_and_bio_encryption(client, app):
    response = client.post("/register", data={
        "username": "testuser@example.com",
        "password": "StrongPass!23",
        "bio": "Hello <b>world</b>"
    }, follow_redirects=True)

    assert b"Registration successful!" in response.data

    user = User.query.filter_by(username="testuser@example.com").first()
    assert user is not None
    assert user.bio != "Hello <b>world</b>"  # Should be encrypted

    from app.utils import decrypt_bio
    decrypted = decrypt_bio(user.bio)
    assert decrypted == "Hello <b>world</b>"


# ------------------- Login & Pepper -------------------
def test_login_requires_pepper(client, app):
    from app.utils import encrypt_bio
    from werkzeug.security import generate_password_hash

    # Setup user with known pepper
    user = User(
        username="pepperuser@example.com",
        password=generate_password_hash("MyPass!23" + app.config["PASSWORD_PEPPER"]),
        role="user",
        bio=encrypt_bio("Bio content")
    )
    db.session.add(user)
    db.session.commit()

    # Correct login
    response = client.post("/login", data={
        "username": "pepperuser@example.com",
        "password": "MyPass!23"
    }, follow_redirects=True)
    assert b"Login successful" in response.data

    # Wrong password fails
    response = client.post("/login", data={
        "username": "pepperuser@example.com",
        "password": "WrongPass123!"
    }, follow_redirects=True)
    assert b"Invalid username or password" in response.data


# ------------------- Role-based Access -------------------
def test_role_access_control(client, app):
    from app.utils import encrypt_bio
    from werkzeug.security import generate_password_hash

    # Create admin and user
    admin = User(username="admin@test.com",
                 password=generate_password_hash("Admin!123" + app.config["PASSWORD_PEPPER"]), role="admin",
                 bio=encrypt_bio("Admin bio"))
    user = User(username="user@test.com", password=generate_password_hash("User!123" + app.config["PASSWORD_PEPPER"]),
                role="user", bio=encrypt_bio("User bio"))
    db.session.add_all([admin, user])
    db.session.commit()

    # Login as user
    client.post("/login", data={"username": "user@test.com", "password": "User!123"}, follow_redirects=True)
    response = client.get("/admin-panel")
    assert response.status_code == 403  # user cannot access admin page

    # Logout and login as admin
    client.get("/logout")
    client.post("/login", data={"username": "admin@test.com", "password": "Admin!123"}, follow_redirects=True)
    response = client.get("/admin-panel")
    assert response.status_code == 200


# ------------------- Error Pages -------------------
def test_custom_error_pages(client):
    # 404
    response = client.get("/nonexistent")
    assert b"404" in response.data or response.status_code == 404

    # 403 (simulate by abort in a route)
    response = client.get("/admin-panel")  # Not logged in
    assert response.status_code == 302 or response.status_code == 403  # Redirect or forbidden


# ------------------- Security Headers -------------------
def test_security_headers(client):
    response = client.get("/")
    headers = response.headers
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "Content-Security-Policy" in headers
