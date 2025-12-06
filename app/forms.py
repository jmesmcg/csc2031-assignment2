from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, TextAreaField, SubmitField
from wtforms.validators import DataRequired, Email, Length, ValidationError
from app.validate import validate_strong_password, validate_bio
from app.models import User

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(message="Username is required"),
        Email(message="Enter a valid email address"),
        Length(max=80)
    ])
    password = PasswordField('Password', validators=[
        DataRequired(message="Password is required")
    ])
    bio = TextAreaField('Biography', validators=[
        DataRequired(message="Bio is required"),
        Length(max=500)
    ])
    submit = SubmitField('Register')

    def validate_username(self, field):
        if User.query.filter_by(username=field.data.strip()).first():
            raise ValidationError("Username already exists")

    def validate_password(self, field):
        valid, msg = validate_strong_password(field.data, username=self.username.data)
        if not valid:
            raise ValidationError(msg)

    def validate_bio(self, field):
        valid, clean_bio = validate_bio(field.data)
        if not valid:
            raise ValidationError(clean_bio)
        #Replace original data with sanitized version
        field.data = clean_bio


class LoginForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(message="Username is required"),
        Email(message="Enter a valid email address")
    ])
    password = PasswordField('Password', validators=[
        DataRequired(message="Password is required")
    ])
    submit = SubmitField('Login')


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField('Current Password', validators=[
        DataRequired(message="Current password is required")
    ])
    new_password = PasswordField('New Password', validators=[
        DataRequired(message="New password is required")
    ])
    submit = SubmitField('Change Password')

    def __init__(self, username, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.username = username

    def validate_new_password(self, field):
        valid, msg = validate_strong_password(field.data, username=self.username)
        if not valid:
            raise ValidationError(msg)
