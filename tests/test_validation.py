import pytest
from app import create_app, db
from app.models import User
from werkzeug.security import check_password_hash

@pytest.fixture
def client():
    app = create_app()
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    with app.test_client() as client:
        with app.app_context():
            db.drop_all()
            db.create_all()
        yield client

# --------------------------
# Registration Tests
# --------------------------
def test_registration_empty_fields(client):
    resp = client.post('/register', data={
        'username': '',
        'password': '',
        'bio': ''
    }, follow_redirects=True)
    assert b'Username cannot be empty' in resp.data

def test_registration_invalid_email(client):
    resp = client.post('/register', data={
        'username': 'bademail',
        'password': 'Validpass123!',
        'bio': 'Hello'
    }, follow_redirects=True)
    assert b'Username must be a valid email address' in resp.data

def test_registration_long_inputs(client):
    long_username = 'a'*81 + '@test.com'
    long_password = 'p'*129
    long_bio = 'b'*501
    resp = client.post('/register', data={
        'username': long_username,
        'password': 'Validpass123!',
        'bio': 'Hello'
    }, follow_redirects=True)
    assert b'Username is too long' in resp.data

    resp = client.post('/register', data={
        'username': 'user@test.com',
        'password': long_password,
        'bio': 'Hello'
    }, follow_redirects=True)
    assert b'Password is too long' in resp.data

    resp = client.post('/register', data={
        'username': 'user@test.com',
        'password': 'Validpass123!',
        'bio': long_bio
    }, follow_redirects=True)
    assert b'Bio is too long' in resp.data

def test_registration_success(client):
    resp = client.post('/register', data={
        'username': 'user@example.com',
        'password': 'Validpass123!',
        'bio': '<b>Bold</b>'
    }, follow_redirects=True)
    user = User.query.filter_by(username='user@example.com').first()
    assert user is not None
    assert check_password_hash(user.password, 'Validpass123!')
    # Allowed tag preserved
    assert '<b>Bold</b>' in user.bio

# --------------------------
# XSS Sanitization Tests
# --------------------------
def test_bio_sanitization(client):
    resp = client.post('/register', data={
        'username': 'xss@test.com',
        'password': 'Strongpass1!',
        'bio': '<script>alert(1)</script><b>Good</b><i>Italic</i>'
    }, follow_redirects=True)
    user = User.query.filter_by(username='xss@test.com').first()
    # Script tag should be removed
    assert '<script>' not in user.bio
    # Allowed tags preserved
    assert '<b>Good</b>' in user.bio
    assert '<i>Italic</i>' in user.bio

# --------------------------
# Login Tests
# --------------------------
def test_login_invalid_username(client):
    resp = client.post('/login', data={
        'username': 'invalid-email',
        'password': 'pass'
    }, follow_redirects=True)
    assert b'Username must be a valid email address' in resp.data

def test_login_wrong_password(client):
    # First register a valid user
    client.post('/register', data={
        'username': 'login@test.com',
        'password': 'Validpass123!',
        'bio': 'Hello'
    }, follow_redirects=True)

    resp = client.post('/login', data={
        'username': 'login@test.com',
        'password': 'Wrongpass'
    }, follow_redirects=True)
    assert b'Invalid username or password' in resp.data

def test_login_success(client):
    client.post('/register', data={
        'username': 'login2@test.com',
        'password': 'Validpass123!',
        'bio': 'Hello'
    }, follow_redirects=True)

    resp = client.post('/login', data={
        'username': 'login2@test.com',
        'password': 'Validpass123!'
    }, follow_redirects=True)
    # Should redirect to dashboard
    assert b'This is your dashboard' in resp.data or b'Welcome' in resp.data

# --------------------------
# Change Password Tests
# --------------------------
def test_change_password_invalid(client):
    client.post('/register', data={
        'username': 'changepass@test.com',
        'password': 'OldPass123!',
        'bio': 'Bio'
    }, follow_redirects=True)

    # Login first
    client.post('/login', data={
        'username': 'changepass@test.com',
        'password': 'OldPass123!'
    }, follow_redirects=True)

    # Attempt change with wrong current password
    resp = client.post('/change-password', data={
        'current_password': 'WrongPass',
        'new_password': 'NewPass123!'
    }, follow_redirects=True)
    assert b'Current password is incorrect' in resp.data

    # Attempt change with too short new password
    resp = client.post('/change-password', data={
        'current_password': 'OldPass123!',
        'new_password': '123'
    }, follow_redirects=True)
    assert b'Password must be at least 8 characters' in resp.data

def test_change_password_success(client):
    client.post('/register', data={
        'username': 'changepass2@test.com',
        'password': 'OldPass123!',
        'bio': 'Bio'
    }, follow_redirects=True)

    # Login first
    client.post('/login', data={
        'username': 'changepass2@test.com',
        'password': 'OldPass123!'
    }, follow_redirects=True)

    # Change password
    resp = client.post('/change-password', data={
        'current_password': 'OldPass123!',
        'new_password': 'NewPass123!'
    }, follow_redirects=True)
    user = User.query.filter_by(username='changepass2@test.com').first()
    assert check_password_hash(user.password, 'NewPass123!')
    assert b'Password changed successfully' in resp.data

# --------------------------
# Role-Based Access Tests
# --------------------------
def test_role_access_control(client):
    # Register users with different roles
    client.post('/register', data={
        'username': 'admin@test.com',
        'password': 'AdminPass123!',
        'bio': 'Admin bio',
        'role': 'admin'
    }, follow_redirects=True)
    client.post('/register', data={
        'username': 'mod@test.com',
        'password': 'ModPass123!',
        'bio': 'Mod bio',
        'role': 'moderator'
    }, follow_redirects=True)
    client.post('/register', data={
        'username': 'user@test.com',
        'password': 'UserPass123!',
        'bio': 'User bio',
        'role': 'user'
    }, follow_redirects=True)

    # Non-admin cannot access admin panel
    client.post('/login', data={'username': 'user@test.com', 'password': 'UserPass123!'}, follow_redirects=True)
    resp = client.get('/admin-panel')
    assert resp.status_code == 403

    # Admin can access
    client.post('/login', data={'username': 'admin@test.com', 'password': 'AdminPass123!'}, follow_redirects=True)
    resp = client.get('/admin-panel')
    assert resp.status_code == 200

    # Moderator can access moderator page
    client.post('/login', data={'username': 'mod@test.com', 'password': 'ModPass123!'}, follow_redirects=True)
    resp = client.get('/moderator')
    assert resp.status_code == 200
