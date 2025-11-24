# config.py
import os
from datetime import timedelta


class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-key')
    SQLALCHEMY_DATABASE_URI = os.getenv('DATABASE_URL', 'sqlite:///site.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    PASSWORD_PEPPER = os.environ.get("PASSWORD_PEPPER", "dev-pepper")
    BIO_AES_KEY = os.environ.get("BIO_AES_KEY", None)  # must be set in prod

    # Prevent overly large requests (e.g., huge bio or file uploads)
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024  # 2 MB
    #SESSION_COOKIE_SECURE = False        # HTTPS only
    #SESSION_COOKIE_HTTPONLY = False      # JS cannot access cookie
    #SESSION_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)  # Auto-logout after inactivity
    SESSION_REFRESH_EACH_REQUEST = True

class DevelopmentConfig(Config):
    DEBUG = True
    SECRET_KEY = "dev-key"  # fixed value ensures CSRF works
    SQLALCHEMY_DATABASE_URI = os.environ.get("DEV_DATABASE_URI", "sqlite:///dev.db")

class ProductionConfig(Config):
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = os.environ.get("PROD_DATABASE_URI")