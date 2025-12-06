import re
import bleach
from cryptography.fernet import Fernet
from flask import current_app

#Email validation
EMAIL_REGEX = re.compile(r"^[\w\.-]+@[\w\.-]+\.\w{2,4}$")

#Allowed HTML tags and attributes for user-generated content
ALLOWED_TAGS = ['b', 'i', 'u', 'em', 'strong', 'a', 'p', 'ul', 'ol', 'li', 'br']
ALLOWED_ATTRIBUTES = {
    'a': ['href', 'title']
}

PASSWORD_BLACKLIST = [
    "Password123$", "Qwerty123!", "Adminadmin1@", "weLcome123!"
]

def validate_username(username):
    #Check that username is a valid email and length is appropriate
    if not username:
        return False, "Username cannot be empty"
    if not EMAIL_REGEX.match(username):
        return False, "Username must be a valid email address"
    if len(username) > 80:
        return False, "Username is too long"
    return True, ""

def validate_password(password):
    #Check password for minimum length and basic rules
    if not password:
        return False, "Password cannot be empty"
    if len(password) < 8:
        return False, "Password must be at least 8 characters"
    if len(password) > 128:
        return False, "Password is too long"
    return True, ""

def validate_strong_password(password, username=None):
    if len(password) < 10:
        return False, "Password must be at least 10 characters long"
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter"
    if not re.search(r"\d", password):
        return False, "Password must include at least one digit"
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False, "Password must include at least one special character"
    if username:
        #strip domain and non-alphanumerics for username check
        uname_part = re.sub(r'[^a-zA-Z0-9]', '', username.split('@')[0])
        if uname_part.lower() in re.sub(r'[^a-zA-Z0-9]', '', password).lower():
            return False, "Password cannot contain the username"
    for banned in PASSWORD_BLACKLIST:
        if password == banned:
            return False, "Password is too common; choose a different one"
    #Check for repeated sequences like aaa, 111, !!!
    if re.search(r"(.)\1\1", password):
        return False, "Password cannot contain repeated character sequences"
    return True, ""

def validate_bio(bio):
    #Check bio for length and sanitize HTML
    if not bio:
        return False, "Bio cannot be empty"
    if len(bio) > 500:
        return False, "Bio is too long"
    #Sanitize user input to allow only whitelisted HTML
    clean_bio = bleach.clean(bio, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRIBUTES, strip=True)
    return True, clean_bio

def _get_fernet():
    #Return a Fernet instance using the configured CRYPTO_KEY.

    #CRYPTO_KEY must be a urlsafe base64-encoded 32-byte key
    key = current_app.config.get('CRYPTO_KEY')
    if not key:
        raise RuntimeError("CRYPTO_KEY must be set in config or environment")
    #If already bytes use directly if str encode to bytes
    if isinstance(key, str):
        key_bytes = key.encode()
    else:
        key_bytes = key
    return Fernet(key_bytes)


def encrypt_bio(plain_text):
    #Encrypt bio text for storage.
    try:
        f = _get_fernet()
        token = f.encrypt(plain_text.encode('utf-8'))
        return token.decode('utf-8')
    except Exception:
        return plain_text  # safe fallback for dev/test


def decrypt_bio(token_text):
    #Decrypt bio text for display. Returns a safe fallback on failure.
    try:
        f = _get_fernet()
        if not token_text:
            return "[bio unavailable]"
        recovered = f.decrypt(token_text.encode('utf-8'))
        return recovered.decode('utf-8')
    except Exception:
        return "[bio unavailable]"
