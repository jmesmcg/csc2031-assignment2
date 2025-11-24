import re
import bleach
from email_validator import validate_email, EmailNotValidError


# -----------------------------------------------------
# Whitelist for bio sanitisation (required by assignment)
# -----------------------------------------------------
ALLOWED_TAGS = [
    "b", "i", "u", "em", "strong", "a", "p",
    "ul", "ol", "li", "br"
]

ALLOWED_ATTRIBUTES = {
    "a": ["href", "title"]
}

ALLOWED_PROTOCOLS = ["http", "https"]


# -----------------------------------------------------
# Email Validation
# -----------------------------------------------------
def validate_email_address(email: str) -> str:
    """
    Validate syntactic + semantic correctness of email address.
    Returns the normalized email or raises ValueError.
    """

    if not email or len(email) > 120:
        raise ValueError("Email must not be empty and must be under 120 characters.")

    try:
        validated = validate_email(email)
        return validated.email.lower()
    except EmailNotValidError as e:
        raise ValueError(f"Invalid email address: {str(e)}")


# -----------------------------------------------------
# Password Blacklist (required by assignment)
# -----------------------------------------------------
PASSWORD_BLACKLIST = {
    "password123$", "qwerty123!", "adminadmin1@", "welcome123!", "weLcome123!"
}


# -----------------------------------------------------
# Password Policy Enforcement (Part B requirement)
# -----------------------------------------------------
def validate_password_strength(password: str, username: str = None) -> None:
    """
    Enforces strong password rules:
        - Min length: 10 characters
        - At least 1 uppercase letter
        - At least 1 digit
        - At least 1 special character
        - Must NOT contain username/email
        - Must NOT be blacklisted
        - Must NOT contain repeated sequences (aaa, !!!, 111, etc.)
    Raises ValueError if invalid.
    """

    if not password or len(password) < 10:
        raise ValueError("Password must be at least 10 characters long.")

    # Uppercase
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password must include at least one uppercase letter.")

    # Digit
    if not re.search(r"[0-9]", password):
        raise ValueError("Password must include at least one digit.")

    # Special character
    if not re.search(r"[^A-Za-z0-9]", password):
        raise ValueError("Password must include at least one special character.")

    # Blacklist check
    if password.lower() in PASSWORD_BLACKLIST:
        raise ValueError("This password is too common or unsafe. Choose a more secure password.")

    # Prevent using username / email inside password
    if username:
        user_clean = username.lower()
        if user_clean in password.lower():
            raise ValueError("Password must not contain the username or email address.")

    # Prevent repeated character patterns (aaa, 111, !!!)
    if re.search(r"(.)\1{2,}", password):
        raise ValueError("Password must not contain repeated character sequences like 'aaa'.")

    # Prevent sequences like abc, 123, qwerty
    sequences = ["123", "abc", "qwerty"]
    lower_pass = password.lower()
    for seq in sequences:
        if seq in lower_pass:
            raise ValueError("Password must not contain obvious sequences (e.g., 123, abc, qwerty).")


# -----------------------------------------------------
# General string validation
# -----------------------------------------------------
def validate_string(input_str: str, field: str, min_len=1, max_len=500) -> str:
    """
    Basic syntactic validation: not empty, within length bounds.
    """
    if not input_str:
        raise ValueError(f"{field} cannot be empty.")

    if len(input_str) < min_len:
        raise ValueError(f"{field} must be at least {min_len} characters.")

    if len(input_str) > max_len:
        raise ValueError(f"{field} must not exceed {max_len} characters.")

    return input_str.strip()


# -----------------------------------------------------
# Bio Sanitisation (XSS protection)
# -----------------------------------------------------
def sanitize_bio(bio: str) -> str:
    """
    Sanitises HTML content using a whitelist.
    Prevents XSS while allowing safe formatting.
    """
    if not bio:
        return ""

    cleaned = bleach.clean(
        bio,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        protocols=ALLOWED_PROTOCOLS,
        strip=True
    )
    return cleaned.strip()


# -----------------------------------------------------
# Full validation pipeline for registration and updates
# -----------------------------------------------------
def validate_new_user_input(username: str, password: str, bio: str):
    """
    Validates all user-supplied fields for registration.
    Returns normalized values or raises ValueError.
    """

    valid_email = validate_email_address(username)
    validate_password_strength(password, username)
    valid_bio = sanitize_bio(validate_string(bio, "Bio", min_len=1, max_len=500))

    return valid_email, password, valid_bio
