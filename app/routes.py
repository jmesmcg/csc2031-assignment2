import functools
import uuid

from flask import request, render_template, redirect, url_for, session, Blueprint, flash, abort, g, current_app

from app.forms import LoginForm, RegistrationForm, ChangePasswordForm
from app.validate import validate_username, validate_bio, validate_strong_password, decrypt_bio, encrypt_bio
from werkzeug.security import check_password_hash, generate_password_hash
from app import db
from app.models import User

main = Blueprint('main', __name__)

def login_required(f):
    #Decorator to make sure the user is logged in and the session matches a real user
    @functools.wraps(f)
    def wrapped(*args, **kwargs):
        username = session.get('user')
        if not username:
            flash('Please log in to access this page', 'error')
            current_app.logger.warning(f"Unauthorized access attempt to {request.path} from IP {request.remote_addr}")
            return redirect(url_for('main.login'))

        #Re-load the user from the DB each request
        user = User.query.filter_by(username=username).first()
        if not user:
            #Invalid session state
            session.clear()
            flash('Session invalid. Please log in again.', 'error')
            current_app.logger.warning(f"Invalid session for username {username} at {request.path} from IP {request.remote_addr}")
            return redirect(url_for('main.login'))

        #Attach to flask.g for route handlers to use safely
        g.current_user = user
        return f(*args, **kwargs)
    return wrapped


def roles_required(*allowed_roles):
    #Decorator to ensure the current user has one of the allowed roles.
    def decorator(f):
        @functools.wraps(f)
        @login_required
        def wrapped(*args, **kwargs):
            user = getattr(g, 'current_user', None)
            #only allow access if the role matches one of the allowed
            if user is None or user.role not in allowed_roles:
                current_app.logger.warning(
                    f"Access denied for user={getattr(user, 'username', None)} role={getattr(user, 'role', None)} "
                    f"to route {request.path} from IP {request.remote_addr}"
                )
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator

@main.route('/')
def home():
    return render_template('home.html')

@main.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        password = form.password.data

        # Validate username format
        valid, msg = validate_username(username)
        if not valid:
            flash(msg, 'error')
            current_app.logger.warning(f"Login failed: invalid username format '{username}' from IP {request.remote_addr}")
            return render_template('login.html')

        user = User.query.filter_by(username=username).first()
        pepper = current_app.config.get('PASSWORD_PEPPER', '')
        if user and check_password_hash(user.password, password + pepper):
            session.clear()
            session['_id'] = str(uuid.uuid4())
            session['user'] = user.username
            session['role'] = user.role
            try:
                session['bio'] = decrypt_bio(user.bio)
            except Exception:
                session['bio'] = "[bio unavailable]"
            flash('Login successful!', 'success')
            current_app.logger.info(f"Login successful for user={user.username} from IP {request.remote_addr}")
            return redirect(url_for('main.dashboard'))
        else:
            flash('Invalid username or password', 'error')
            current_app.logger.warning(f"Login failed for username={username} from IP {request.remote_addr}")

    return render_template('login.html', form=form)

@main.route('/logout')
def logout():
    username = session.get('user')
    session.clear()
    flash('logged out.', 'success')
    current_app.logger.info(f"User '{username}' logged out from IP {request.remote_addr}")
    return redirect(url_for('main.home'))

@main.route('/dashboard')
@login_required
def dashboard():
    user = g.current_user
    #decrypt bio for display use safe fallback if decryption fails
    try:
        bio = decrypt_bio(user.bio)
    except Exception:
        bio = "[bio unavailable]"
    return render_template('dashboard.html', username=user.username, bio=bio)

@main.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        pepper = current_app.config.get('PASSWORD_PEPPER', '')
        hashed_pw = generate_password_hash(form.password.data + pepper)

        #sanitize and encrypt bio
        valid, sanitized = validate_bio(form.bio.data)
        if not valid:
            flash(sanitized, 'error')
            current_app.logger.warning(f"Registration failed for username={form.username.data} from IP {request.remote_addr}: invalid bio")
            return render_template('register.html', form=form)

        try:
            enc_bio = encrypt_bio(sanitized)
        except RuntimeError:
            #encryption not configured
            enc_bio = sanitized
        new_user = User(
            username=form.username.data.strip(),
            password=hashed_pw,
            role='user',
            bio=enc_bio
        )

        db.session.add(new_user)
        db.session.commit()
        flash("Registration successful!", "success")
        current_app.logger.info(f"New user registered: {new_user.username} from IP {request.remote_addr}")
        return redirect(url_for('main.login'))

    return render_template('register.html', form=form)

@main.route('/admin-panel')
@roles_required('admin')
def admin():
    #Only an admin will reach this point
    return render_template('admin.html')

@main.route('/moderator')
@roles_required('moderator')
def moderator():
    #Only a moderator will reach this point
    return render_template('moderator.html')

@main.route('/user-dashboard')
@roles_required('user')
def user_dashboard():
    #Ensure user can only access their own dashboard
    user = g.current_user
    return render_template('user_dashboard.html', username=user.username)


@main.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    user = g.current_user
    form = ChangePasswordForm(username=user.username)
    if form.validate_on_submit():
        pepper = current_app.config.get('PASSWORD_PEPPER', '')
        if not check_password_hash(user.password, form.current_password.data + pepper):
            flash('Current password is incorrect', 'error')
            current_app.logger.warning(f"Failed password change attempt for user={user.username} from IP {request.remote_addr}")
        else:
            valid, msg = validate_strong_password(form.new_password.data, username=user.username)
            if not valid:
                flash(msg, 'error')
                current_app.logger.warning(f"Failed password change for user={user.username} from IP {request.remote_addr}: {msg}")
            else:
                user.password = generate_password_hash(form.new_password.data + pepper)
                db.session.commit()
                flash('Password changed successfully', 'success')
                current_app.logger.info(f"User '{user.username}' changed password successfully from IP {request.remote_addr}")
                return redirect(url_for('main.dashboard'))
    return render_template('change_password.html', form=form)

@main.app_errorhandler(403)
def forbidden(e):
    return render_template('403.html', message=getattr(e, 'description', 'Forbidden')), 403


@main.app_errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404

@main.app_errorhandler(400)
def bad_request(e):
    current_app.logger.warning(f"400 Bad Request at {request.path} from IP {request.remote_addr}")
    return render_template("400.html"), 400

@main.app_errorhandler(500)
def internal_error(e):
    current_app.logger.error(f"500 Internal Server Error at {request.path} from IP {request.remote_addr}: {e}")
    return render_template("500.html"), 500
