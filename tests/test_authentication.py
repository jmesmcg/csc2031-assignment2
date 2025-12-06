import pytest
from app import create_app, db
from app.models import User
from werkzeug.security import check_password_hash

@pytest.fixture
def app():
    app = create_app()
    app.config.update({
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "DEBUG": False
    })

    with app.app_context():
        db.drop_all()
        db.create_all()
    yield app

@pytest.fixture
def client(app):
    return app.test_client()

@pytest.fixture
def runner(app):
    return app.test_cli_runner()

# -------------------------
# Helper to register user
# -------------------------
def register_user(client, username, password, bio="Hello"):
    return client.post('/register', data={
        "username": username,
        "password": password,
        "bio": bio
    }, follow_redirects=True)

def login_user(client, username, password):
    return client.post('/login', data={
        "username": username,
        "password": password
    }, follow_redirects=True)

# -------------------------
# Test strong password rules
# -------------------------
@pytest.mark.parametrize("password,msg_substring", [
    ("short1!", "at least 10 characters"),
    ("nouppercase1!", "uppercase"),
    ("NoNumber!!", "one digit"),
    ("NoSpecial123", "special character"),
    ("Password123$", "too common"),
    ("user1EMAIL!!1", "cannot contain the username"),
    ("aaaAAA111!!!", "repeated character sequences")
])
def test_strong_password_validation(client, password, msg_substring):
    resp = register_user(client, "user1@email.com", password)
    assert msg_substring.encode() in resp.data

# -------------------------
# Test registration & hashed passwords
# -------------------------
def test_successful_registration(client, app):
    resp = register_user(client, "validuser@email.com", "StrongPass1!")
    assert b"Registration successful" in resp.data

    with app.app_context():
        user = User.query.filter_by(username="validuser@email.com").first()
        assert user is not None
        assert check_password_hash(user.password, "StrongPass1!")

# -------------------------
# Test login/logout and session management
# -------------------------
def test_login_logout(client):
    # Register user
    register_user(client, "loginuser@email.com", "StrongPass1!")

    # Login
    resp = login_user(client, "loginuser@email.com", "StrongPass1!")
    assert b"Login successful" in resp.data
    # Session should contain username
    with client.session_transaction() as sess:
        assert sess["user"] == "loginuser@email.com"

    # Logout
    resp = client.get('/logout', follow_redirects=True)
    assert b"logged out" in resp.data
    with client.session_transaction() as sess:
        assert "user" not in sess

# -------------------------
# Test reauthentication for password change
# -------------------------
def test_change_password_requires_current(client):
    register_user(client, "changepass@email.com", "StrongPass1!")
    login_user(client, "changepass@email.com", "StrongPass1!")

    # Attempt change with wrong current password
    resp = client.post('/change-password', data={
        "current_password": "WrongPass1!",
        "new_password": "NewStrong1!"
    }, follow_redirects=True)
    assert b"Current password is incorrect" in resp.data

    # Attempt change with weak new password
    resp = client.post('/change-password', data={
        "current_password": "StrongPass1!",
        "new_password": "weak"
    }, follow_redirects=True)
    assert b"at least 10 characters" in resp.data

    # Successful change
    resp = client.post('/change-password', data={
        "current_password": "StrongPass1!",
        "new_password": "NewStrong1!"
    }, follow_redirects=True)
    assert b"Password changed successfully" in resp.data

# -------------------------
# Test session fixation prevention
# -------------------------
def test_session_fixation(client):
    register_user(client, "fixation@email.com", "StrongPass1!")

    # Before login, session empty
    with client.session_transaction() as sess:
        sess_id_before = sess.get("_id")

    login_user(client, "fixation@email.com", "StrongPass1!")

    with client.session_transaction() as sess:
        sess_id_after = sess.get("_id")
        # Session should be cleared and renewed
        assert sess.get("user") == "fixation@email.com"
        assert sess_id_before != sess_id_after

