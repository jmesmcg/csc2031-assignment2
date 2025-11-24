# app/models.py (important parts)
import os

from cryptography.fernet import Fernet

from app import db
from werkzeug.security import generate_password_hash, check_password_hash

FERNET_KEY = os.getenv("FERNET_KEY") or Fernet.generate_key()
fernet = Fernet(FERNET_KEY)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), default='user', nullable=False)
    bio = db.Column(db.LargeBinary, nullable=False)

    _PEPPER = os.environ.get("PASSWORD_PEPPER", "default-pepper")  # never hardcode in production

    def set_password(self, password: str):
        # Combine password with pepper
        combined = password + self._PEPPER
        self.password_hash = generate_password_hash(combined, method="pbkdf2:sha256", salt_length=16)

    def check_password(self, password: str) -> bool:
        combined = password + self._PEPPER
        return check_password_hash(self.password_hash, combined)

    def is_admin(self) -> bool:
        return self.role == "admin"

    def set_bio(self, bio: str):
        from app.utils.crypto import encrypt_bio
        self.bio = encrypt_bio(bio)

    def get_bio(self) -> str:
        from app.utils.crypto import decrypt_bio
        return decrypt_bio(self.bio)
