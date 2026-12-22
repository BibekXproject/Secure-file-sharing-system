"""
Shared utility helpers for audit logging, secure tokens, and Google Authenticator TOTP.
"""

import base64
import io
import os
import secrets

import pyotp
import qrcode
from django.conf import settings

from .models import ActivityLog


def get_client_ip(request) -> str | None:
    """Return the client IP address, honoring X-Forwarded-For when present."""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')


def sanitize_filename(filename: str) -> str:
    """Strip directory paths and control characters from an uploaded filename."""
    cleaned = os.path.basename(filename or 'download.bin')
    cleaned = cleaned.replace('"', '').replace('\r', '').replace('\n', '')
    return cleaned or 'download.bin'


def log_activity(request, action: str, file=None, details: str = '') -> ActivityLog:
    """Record an event in the ActivityLog audit trail."""
    user = request.user if request and request.user.is_authenticated else None
    ip_address = get_client_ip(request) if request else None
    user_agent = request.META.get('HTTP_USER_AGENT', '')[:255] if request else ''

    return ActivityLog.objects.create(
        user=user,
        action=action,
        file=file,
        details=details,
        ip_address=ip_address,
        user_agent=user_agent,
    )


def generate_secure_token(length: int = 32) -> str:
    """Generate a high-entropy URL-safe share token."""
    return secrets.token_urlsafe(length)


def generate_totp_secret() -> str:
    """Generate a random base32 secret compatible with Google Authenticator."""
    return pyotp.random_base32()


def get_totp_uri(user, secret: str) -> str:
    """Build the otpauth:// provisioning URI for Google Authenticator QR enrollment."""
    issuer = getattr(settings, 'TOTP_ISSUER_NAME', 'SecureFileShare-AES')
    return pyotp.totp.TOTP(secret).provisioning_uri(
        name=user.username,
        issuer_name=issuer,
    )


def generate_qr_code_base64(uri: str) -> str:
    """Render a provisioning URI as a base64-encoded PNG data URI."""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=6,
        border=2,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")

    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    encoded = base64.b64encode(buffer.getvalue()).decode('utf-8')
    return f"data:image/png;base64,{encoded}"


def verify_totp_code(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code allowing a +/- 1 interval (30s) clock drift."""
    if not secret or not code:
        return False
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)
