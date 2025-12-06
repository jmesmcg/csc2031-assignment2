import os
from cryptography.fernet import Fernet

class BaseConfig:
    DEBUG = os.getenv('FLASK_DEBUG', 'False').lower() in ('1', 'true')
    SECRET_KEY = os.getenv('SECRET_KEY', 'supersecretkey')
    SQLALCHEMY_DATABASE_URI = os.getenv('DATABASE_URL', 'sqlite:///site.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    PASSWORD_PEPPER = os.getenv('PASSWORD_PEPPER', 'testpepper123!')
    CRYPTO_KEY = os.getenv('CRYPTO_KEY', Fernet.generate_key().decode())
    HSTS_MAX_AGE = int(os.getenv('HSTS_MAX_AGE', '63072000'))
    HSTS_INCLUDE_SUBDOMAINS = os.getenv('HSTS_INCLUDE_SUBDOMAINS', 'True').lower() in ('1', 'true')


class ProductionConfig(BaseConfig):
    DEBUG = False

    # Check required secrets at runtime in a safe way
    @classmethod
    def validate_secrets(cls):
        if not cls.SECRET_KEY or not cls.PASSWORD_PEPPER or not cls.CRYPTO_KEY:
            raise RuntimeError(
                "Production secrets are not properly configured. "
                "Set SECRET_KEY, PASSWORD_PEPPER, and CRYPTO_KEY."
            )


class DevelopmentConfig(BaseConfig):
    DEBUG = True
