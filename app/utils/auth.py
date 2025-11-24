from functools import wraps
from flask import session, redirect, url_for, flash


# -----------------------------
# Login Required Decorator
# -----------------------------
def login_required(view_func):
    """
    Ensures the user is logged in before accessing the route.
    Prevents unauthenticated access.
    """
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("You must be logged in to access this page.", "warning")
            return redirect(url_for("main.login"))
        return view_func(*args, **kwargs)
    return wrapper


# -----------------------------
# Role-Based Access Control
# -----------------------------
def role_required(*allowed_roles):
    """
    Enforce RBAC for a route.
    Example: @role_required("admin") or @role_required("admin", "moderator")
    """
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(*args, **kwargs):
            user_role = session.get("role")

            if user_role is None:
                flash("Please log in first.", "warning")
                return redirect(url_for("main.login"))

            if user_role not in allowed_roles:
                flash("You do not have permission to access this resource.", "danger")
                return redirect(url_for("main.home"))

            return view_func(*args, **kwargs)
        return wrapper
    return decorator


# -----------------------------
# Prevent IDOR / Object Access
# -----------------------------
def prevent_user_id_injection(param_name="user_id"):
    """
    Ensures users cannot access another user's resources by modifying URL parameters.
    Admins are allowed elevated access.
    Example usage:
        @app.route("/profile/<int:user_id>")
        @login_required
        @prevent_user_id_injection("user_id")
        def profile(user_id):
            ...
    """
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(*args, **kwargs):
            logged_in_user_id = session.get("user_id")
            target_user_id = kwargs.get(param_name)

            # Only admin can access others
            if target_user_id != logged_in_user_id and session.get("role") != "admin":
                flash("Unauthorized access.", "danger")
                return redirect(url_for("main.home"))

            return view_func(*args, **kwargs)
        return wrapper
    return decorator
