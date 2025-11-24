# app/routes.py
from flask import Blueprint, render_template, redirect, url_for, session, flash
from app.forms import LoginForm, RegisterForm, ChangePasswordForm
from app.models import User
from app import db
from .utils.auth import login_required, role_required

main = Blueprint("main", __name__)


# ----------------------
# Home
# ----------------------
@main.route("/")
def home():
    return render_template("home.html")


# ----------------------
# Login
# ----------------------
@main.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()

    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()

        if user and user.check_password(form.password.data):
            session["user_id"] = user.id
            session["user"] = user.username
            session["role"] = user.role
            flash("Login successful!", "success")
            return redirect(url_for("main.dashboard"))

        flash("Invalid username or password", "danger")

    return render_template("login.html", form=form)


# ----------------------
# Logout
# ----------------------
@main.route("/logout")
@login_required
def logout():
    session.clear()
    flash("Logged out successfully.", "info")
    return redirect(url_for("main.home"))


# ----------------------
# Register
# ----------------------
@main.route("/register", methods=["GET", "POST"])
def register():
    form = RegisterForm()
    if form.validate_on_submit():

        # Check for duplicate BEFORE inserting
        existing = User.query.filter_by(username=form.username.data.lower()).first()
        if existing:
            flash("That email is already registered. Please use another.", "danger")
            return render_template("register.html", form=form)

        user = User(
            username=form.username.data.lower(),
            role="user"
        )
        user.set_password(form.password.data)
        user.set_bio(form.bio.data)

        try:
            db.session.add(user)
            db.session.commit()
        except Exception as e:
            db.session.rollback()
            flash("An unexpected error occurred while creating your account.", "danger")
            return render_template("register.html", form=form)

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("main.login"))

    return render_template("register.html", form=form)


# ----------------------
# Dashboard
# ----------------------
@main.route("/dashboard")
@login_required
def dashboard():
    user = User.query.filter_by(username=session.get("user")).first()

    if user is None:
        flash("User not found. Please log in again.", "danger")
        session.clear()
        return redirect(url_for("main.login"))

    return render_template("dashboard.html", user=user)


# ----------------------
# Moderator
# ----------------------
@main.route("/moderator")
@login_required
@role_required("moderator")
def moderator():
    return render_template("moderator.html")


# ----------------------
# Admin
# ----------------------
@main.route("/admin")
@login_required
@role_required("admin")
def admin():
    users = User.query.all()
    return render_template("admin.html", users=users)


# ----------------------
# Change Password
# ----------------------
@main.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    form = ChangePasswordForm()
    user = User.query.get(session["user_id"])

    if form.validate_on_submit():

        # Check existing password
        if not user.check_password(form.current_password.data):
            flash("Current password is incorrect.", "danger")
            return render_template("change_password.html", form=form)

        # Set new password
        user.set_password(form.new_password.data)
        db.session.commit()

        flash("Password updated successfully!", "success")
        return redirect(url_for("main.dashboard"))

    return render_template("change_password.html", form=form)
