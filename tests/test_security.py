import pytest
from bs4 import BeautifulSoup
from app import create_app, db
from app.models import User
from werkzeug.security import check_password_hash


@pytest.fixture
def app():
    app = create_app()
    app.config.update({
        "TESTING": True,
        "WTF_CSRF_ENABLED": True,  # Ensure CSRF is enforced
        "DEBUG": False
    })

    with app.app_context():
        db.drop_all()
        db.create_all()
    yield app


@pytest.fixture
def client(app):
    return app.test_client()


# -------------------------
# Helper functions
# -------------------------
def get_csrf_token(response):
    """Extract CSRF token from a form in HTML response"""
    soup = BeautifulSoup(response.data, 'html.parser')
    token_input = soup.find('input', {'name': 'csrf_token'})
    if token_input:
        return token_input['value']
    return None


def register_user(client, username, password, bio="Hello"):
    resp = client.get('/register')
    token = get_csrf_token(resp)
    return client.post('/register', data={
        "username": username,
        "password": password,
        "bio": bio,
        "csrf_token": token
    }, follow_redirects=True)


def login_user(client, username, password):
    resp = client.get('/login')
    token = get_csrf_token(resp)
    return client.post('/login', data={
        "username": username,
        "password": password,
        "csrf_token": token
    }, follow_redirects=True)


# -------------------------
# XSS / Sanitization tests
# -------------------------
def test_bio_sanitization(client):
    malicious_bio = '<script>alert("XSS")</script><b>Bold</b>'
    register_user(client, "xssuser@email.com", "StrongPass1!", bio=malicious_bio)

    resp = client.get('/dashboard')
    # Should not contain raw <script>, but <b> is allowed
    assert b'<script>' not in resp.data
    assert b'&lt;script&gt;' in resp.data or b'<b>Bold</b>' in resp.data


def test_flash_message_escaping(client):
    # Flash message containing JS
    resp = client.get('/register')
    token = get_csrf_token(resp)
    client.post('/register', data={
        "username": "user<script>@email.com",
        "password": "StrongPass1!",
        "bio": "Hello",
        "csrf_token": token
    }, follow_redirects=True)

    resp = client.get('/register')
    # JS in username should be escaped in flash messages
    assert b'<script>' not in resp.data


# -------------------------
# CSRF protection tests
# -------------------------
def test_change_password_requires_csrf(client):
    register_user(client, "csrfuser@email.com", "StrongPass1!")
    login_user(client, "csrfuser@email.com", "StrongPass1!")

    # Attempt to change password without CSRF token
    resp = client.post('/change-password', data={
        "current_password": "StrongPass1!",
        "new_password": "NewStrong1!"
    }, follow_redirects=True)
    # Should reject due to missing CSRF
    assert b'The CSRF token is missing' in resp.data or resp.status_code == 400


def test_session_fixation_prevention(client):
    register_user(client, "sessuser@email.com", "StrongPass1!")

    # Before login, session empty
    with client.session_transaction() as sess:
        sess_id_before = sess.get("_id")

    login_user(client, "sessuser@email.com", "StrongPass1!")

    with client.session_transaction() as sess:
        sess_id_after = sess.get("_id")
        assert sess.get("user") == "sessuser@email.com"
        # New session ID should be different
        assert sess_id_before != sess_id_after
