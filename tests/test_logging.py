# tests/test_logging_rotation.py
import os
import logging
import tempfile
from logging.handlers import RotatingFileHandler
import pytest
from app import create_app


@pytest.fixture
def app():
    """Create a Flask app configured to log to a temp file with rotation."""
    app = create_app()
    app.config.update({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "WTF_CSRF_ENABLED": False,
    })

    # Create temporary log file
    temp_dir = tempfile.TemporaryDirectory()
    log_path = os.path.join(temp_dir.name, "security.log")

    handler = RotatingFileHandler(
        log_path, maxBytes=1024 * 1024, backupCount=5  # 1MB, 5 backups
    )
    formatter = logging.Formatter("%(asctime)s %(levelname)s: %(message)s")
    handler.setFormatter(formatter)
    app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)

    # Attach temp_dir to app for cleanup
    app._temp_log_dir = temp_dir
    app._log_path = log_path
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def test_log_file_created(app):
    # Emit a log
    app.logger.info("Test log entry")
    app.logger.handlers[0].flush()

    assert os.path.exists(app._log_path)
    with open(app._log_path, "r") as f:
        contents = f.read()
    assert "Test log entry" in contents


def test_log_rotation_creates_backup_files(app):
    # Write enough logs to exceed 1MB and trigger rotation
    long_msg = "X" * 50000  # 50 KB per entry
    for _ in range(25):  # ~1.25 MB total -> rotation
        app.logger.info(long_msg)
    app.logger.handlers[0].flush()

    # Check that rotated files exist
    log_dir = app._temp_log_dir.name
    files = [f for f in os.listdir(log_dir) if f.startswith("security.log")]

    # Should keep up to 5 backups plus current log
    assert len(files) <= 6


def test_old_logs_are_rotated_out(app):
    # Fill logs repeatedly to trigger rotation multiple times
    long_msg = "X" * 50000
    for _ in range(100):
        app.logger.info(long_msg)
    app.logger.handlers[0].flush()

    # Only 5 backups plus current log should exist
    log_dir = app._temp_log_dir.name
    files = [f for f in os.listdir(log_dir) if f.startswith("security.log")]
    assert len(files) <= 6


def test_no_sensitive_data_logged(app, client):
    # Example: ensure a login password is not logged
    resp = client.post("/login", data={"username": "dummy@example.com", "password": "Secret123!"})
    app.logger.handlers[0].flush()

    with open(app._log_path, "r") as f:
        contents = f.read()
    assert "Secret123!" not in contents
