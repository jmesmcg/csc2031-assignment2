import traceback
from flask import request, render_template, redirect, url_for, session, Blueprint, flash, abort
from app import db
from app.models import User
from functools import wraps

main = Blueprint("main", __name__)


# -------------------------
# Helper decorators
# -------------------------
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user" not in session:
            flash("You must be logged in to access this page.", "error")
            return redirect(url_for("main.login"))
        return f(*args, **kwargs)

    return decorated_function


def role_required(role):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if session.get("role") != role:
                stack = "".join(traceback.format_stack(limit=25))
                abort(403, description=f"Access denied.\n\n--- STACK (demo) ---\n{stack}")
            return f(*args, **kwargs)

        return decorated_function

    return decorator


# -------------------------
# Public routes
# -------------------------
@main.route("/")
def home():
    return render_template("home.html")


@main.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            # Secure session setup
            session.clear()
            session["user"] = user.username
            session["role"] = user.role
            session.permanent = True  # Uses PERMANENT_SESSION_LIFETIME

            flash("Logged in successfully!", "success")

            # Role-based redirect
            if user.role == "admin":
                return redirect(url_for("main.admin"))
            elif user.role == "moderator":
                return redirect(url_for("main.moderator"))
            else:
                return redirect(url_for("main.user_dashboard"))
        else:
            flash("Invalid username or password.", "error")

    return render_template("login.html")


@main.route("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("main.home"))


@main.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        bio = request.form.get("bio", "").strip()
        role = "user"  # All new registrations are users

        if User.query.filter_by(username=username).first():
            flash("Username already exists.", "error")
            return render_template("register.html")

        user = User(username=username, password=password, role=role, bio=bio)
        db.session.add(user)
        db.session.commit()

        flash("Registration successful! You can now log in.", "success")
        return redirect(url_for("main.login"))

    return render_template("register.html")


# -------------------------
# Role-based routes
# -------------------------
@main.route("/admin-panel")
@login_required
@role_required("admin")
def admin():
    return render_template("admin.html")


@main.route("/moderator")
@login_required
@role_required("moderator")
def moderator():
    return render_template("moderator.html")


@main.route("/user-dashboard")
@login_required
@role_required("user")
def user_dashboard():
    return render_template("user_dashboard.html")


# -------------------------
# Dashboard redirect
# -------------------------
@main.route("/dashboard")
@login_required
def dashboard():
    """Redirect user to role-specific dashboard."""
    role = session.get("role")
    if role == "admin":
        return redirect(url_for("main.admin"))
    elif role == "moderator":
        return redirect(url_for("main.moderator"))
    else:
        return redirect(url_for("main.user_dashboard"))


# -------------------------
# Change password
# -------------------------
@main.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    username = session.get("user")

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")

        user = User.query.filter_by(username=username).first()
        if not user or not user.check_password(current_password):
            flash("Current password is incorrect.", "error")
            return render_template("change_password.html")

        if current_password == new_password:
            flash("New password must be different from current password.", "error")
            return render_template("change_password.html")

        user.set_password(new_password)
        db.session.commit()

        flash("Password changed successfully.", "success")
        return redirect(url_for("main.dashboard"))

    return render_template("change_password.html")
