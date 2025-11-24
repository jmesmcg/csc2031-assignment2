import os
import base64
from flask import Flask, g
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect
from config import Config, DevelopmentConfig


db = SQLAlchemy()
csrf = CSRFProtect()


def generate_nonce(length=16):
    """Return a base64 nonce safe for CSP usage."""
    return base64.b64encode(os.urandom(length)).decode("ascii")


def create_app(config_class=None):
    app = Flask(__name__)
    if config_class is None:
        config_class = DevelopmentConfig
    app.config.from_object(config_class)
    # Initialize extensions
    db.init_app(app)
    csrf.init_app(app)

    # Register blueprints
    from .routes import main
    from .errors import errors
    app.register_blueprint(main)
    app.register_blueprint(errors)

    # -----------------------------
    # Per-request CSP nonce
    # -----------------------------
    @app.before_request
    def set_csp_nonce():
        g.csp_nonce = generate_nonce()

    @app.context_processor
    def inject_csp_nonce():
        return {"csp_nonce": getattr(g, "csp_nonce", "")}

    # -----------------------------
    # Security headers
    # -----------------------------
    @app.after_request
    def set_security_headers(response):
        nonce = getattr(g, "csp_nonce", "")

        # Prevent MIME sniffing
        response.headers["X-Content-Type-Options"] = "nosniff"

        # Prevent clickjacking
        response.headers["X-Frame-Options"] = "DENY"

        # Enable XSS protection (legacy browsers)
        response.headers["X-XSS-Protection"] = "1; mode=block"

        # Force HTTPS
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"

        # Content Security Policy with nonce for inline scripts
        response.headers["Content-Security-Policy"] = (
            f"default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "font-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self';"
        )

        # Permissions policy
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), payment=()"

        # Referrer policy
        response.headers["Referrer-Policy"] = "no-referrer"

        return response

    # -----------------------------
    # Database setup and seeding
    # -----------------------------
    with app.app_context():
        from .models import User

        # Drop and recreate tables (demo purpose)
        db.drop_all()
        db.create_all()

        # Seed users

        predefined_users = [
            {"username": "user1@email.com", "password": "Userpass!23", "role": "user", "bio": "I'm a basic user"},
            {"username": "mod1@email.com", "password": "Modpass!23", "role": "moderator", "bio": "I'm a moderator"},
            {"username": "admin1@email.com", "password": "Adminpass!23", "role": "admin", "bio": "I'm an administrator"}
        ]

        for u in predefined_users:
            user = User(username=u["username"], role=u["role"])
            user.set_password(u["password"])  # store hashed password
            user.set_bio(u["bio"])
            db.session.add(user)
        db.session.commit()

    return app

