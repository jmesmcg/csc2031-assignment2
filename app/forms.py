from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, TextAreaField, SubmitField
from wtforms.validators import DataRequired, Length, EqualTo, ValidationError
from app.utils.validation import (
    validate_email_address,
    validate_password_strength,
    sanitize_bio,
    validate_string
)


# -----------------------------
# Login Form
# -----------------------------
class LoginForm(FlaskForm):
    username = StringField(
        "Email",
        validators=[DataRequired(message="Email is required.")]
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Password is required.")]
    )
    submit = SubmitField("Login")


# -----------------------------
# Register Form
# -----------------------------
class RegisterForm(FlaskForm):
    username = StringField(
        "Email",
        validators=[DataRequired(message="Email is required.")]
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Password is required.")]
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords must match.")
        ]
    )
    bio = TextAreaField(
        "Bio",
        validators=[DataRequired(message="Bio is required.")]
    )
    submit = SubmitField("Register")

    def validate_username(self, field):
        try:
            # normalize & validate email
            field.data = validate_email_address(field.data)
        except ValueError as e:
            raise ValidationError(str(e))

    def validate_password(self, field):
        try:
            validate_password_strength(field.data, username=self.username.data)
        except ValueError as e:
            raise ValidationError(str(e))

    def validate_bio(self, field):
        # Apply length and sanitisation
        try:
            field.data = sanitize_bio(validate_string(field.data, "Bio", min_len=1, max_len=500))
        except ValueError as e:
            raise ValidationError(str(e))


# -----------------------------
# Change Password Form
# -----------------------------
class ChangePasswordForm(FlaskForm):
    current_password = PasswordField(
        "Current Password",
        validators=[DataRequired(message="Current password is required.")]
    )
    new_password = PasswordField(
        "New Password",
        validators=[DataRequired(message="New password is required.")]
    )
    confirm_new_password = PasswordField(
        "Confirm New Password",
        validators=[
            DataRequired(message="Please confirm your new password."),
            EqualTo("new_password", message="Passwords must match.")
        ]
    )
    submit = SubmitField("Change Password")

    def validate_new_password(self, field):
        try:
            # validate new password; re-use current form username
            validate_password_strength(field.data, username=self.current_user_username)
        except ValueError as e:
            raise ValidationError(str(e))

    def set_current_user_username(self, username: str):
        """Set current username for validation against new password."""
        self.current_user_username = username
