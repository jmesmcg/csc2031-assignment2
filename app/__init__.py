import logging
import os
from logging.handlers import RotatingFileHandler

from flask import Flask, render_template
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash

from app.validate import encrypt_bio
from config import BaseConfig

db = SQLAlchemy()
csrf = CSRFProtect()

class DevelopmentConfig(BaseConfig):
    DEBUG = True
    TESTING = True


class ProductionConfig(BaseConfig):
    DEBUG = False
    TESTING = False

def create_app():
    app = Flask(__name__)
    app.config.from_object(ProductionConfig)
    if isinstance(app.config, ProductionConfig):
        ProductionConfig.validate_secrets()

    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=True,  #Only enable if using HTTPS
        SESSION_COOKIE_SAMESITE='Lax',
        PERMANENT_SESSION_LIFETIME=1800  #30 mins
    )

    db.init_app(app)
    csrf.init_app(app)  #CSRF globally

    if not os.path.exists("logs"):
        os.makedirs("logs")
    handler = RotatingFileHandler("logs/security.log", maxBytes=1_000_000, backupCount=5)
    handler.setLevel(logging.INFO)
    formatter = logging.Formatter(
        '%(asctime)s [%(levelname)s] %(message)s'
    )
    handler.setFormatter(formatter)
    app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)

    #Warn if secrets not configured
    if not app.config.get("PASSWORD_PEPPER"):
        app.logger.warning(
            "PASSWORD_PEPPER is NOT set. Using no pepper reduces password security."
        )
    if not app.config.get("CRYPTO_KEY"):
        app.logger.warning(
            "CRYPTO_KEY is NOT set. Bio encryption will not function. Set CRYPTO_KEY for production."
        )

    from .routes import main
    app.register_blueprint(main)


    @app.after_request
    def apply_security_headers(response):

        #Prevent clickjacking
        response.headers['X-Frame-Options'] = 'DENY'

        #Prevent MIME-type sniffing
        response.headers['X-Content-Type-Options'] = 'nosniff'

        #Limit what referrer data is sent externally
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'

        #Restrict browser features
        response.headers['Permissions-Policy'] = (
            "geolocation=(), microphone=(), camera=(), fullscreen=(self)"
        )

        #Strong Content Security Policy
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net https://cdn.jsdelivr.net/npm/sweetalert2@11; "
            "style-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
        )


        return response

    with app.app_context():
        from .models import User
        db.drop_all()
        db.create_all()

        pepper = app.config.get("PASSWORD_PEPPER", "")

        users = [
            {"username": "user1@email.com", "password": "Userpass!23", "role": "user", "bio": "I'm a basic user"},
            {"username": "mod1@email.com", "password": "Modpass!23", "role": "moderator", "bio": "I'm a moderator"},
            {"username": "admin1@email.com", "password": "Adminpass!23", "role": "admin", "bio": "I'm an administrator"}
        ]

        for u in users:
            hashed_pw = generate_password_hash(u["password"] + pepper)

            try:
                enc_bio = encrypt_bio(u["bio"])
            except Exception:
                #Still allow dev env with missing CRYPTO_KEY
                enc_bio = u["bio"]

            user = User(
                username=u["username"],
                password=hashed_pw,
                role=u["role"],
                bio=enc_bio
            )
            db.session.add(user)
            db.session.commit()
            app.logger.info(f"Created user '{u['username']}' with role '{u['role']}'")

        @app.errorhandler(400)
        def bad_request(e):
            return render_template("400.html"), 400

        @app.errorhandler(403)
        def forbidden(e):
            return render_template("403.html"), 403

        @app.errorhandler(404)
        def not_found(e):
            return render_template("404.html"), 404

        @app.errorhandler(500)
        def internal_error(e):
            app.logger.error(f"Internal server error: {e}")
            return render_template("500.html"), 500

        return app

