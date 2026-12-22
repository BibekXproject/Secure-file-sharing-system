"""
Database models for the Secure File Sharing System.

Entities:
    - UserProfile: stores role (sender, receiver, admin) and TOTP 2FA state.
    - SecureFile: metadata and wrapped AES-256-GCM key for an encrypted vault file.
    - FileShare: token-based access grant with permission, passkey, and expiry.
    - FileReport: receiver-filed security report reviewed by administrators.
    - ActivityLog: chronological audit trail of security-relevant events.
"""

import uuid
from datetime import timedelta

from django.contrib.auth.models import User
from django.db import models
from django.utils import timezone


def format_time_remaining(expires_at, is_expired: bool) -> str:
    """Format the remaining lifetime of a file or share link for display."""
    if is_expired:
        return "Expired"
    remaining = expires_at - timezone.now()
    total_seconds = max(0, int(remaining.total_seconds()))
    hours, remainder = divmod(total_seconds, 3600)
    minutes, _ = divmod(remainder, 60)
    if hours > 0:
        return f"{hours}h {minutes}m remaining"
    return f"{minutes}m remaining"


class UserProfile(models.Model):
    """Extends Django's User with application role and Google Authenticator 2FA state."""

    ROLE_SENDER = 'sender'
    ROLE_RECEIVER = 'receiver'
    ROLE_ADMIN = 'admin'
    ROLE_CHOICES = [
        (ROLE_SENDER, 'Sender'),
        (ROLE_RECEIVER, 'Receiver'),
        (ROLE_ADMIN, 'System Administrator'),
    ]

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='profile')
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default=ROLE_RECEIVER)
    totp_secret = models.CharField(max_length=64, blank=True, null=True)
    is_totp_enabled = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.user.username} ({self.get_role_display()})"


class SecureFile(models.Model):
    """Represents a file stored exclusively as AES-256-GCM ciphertext in the vault."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    sender = models.ForeignKey(User, on_delete=models.CASCADE, related_name='uploaded_files')
    original_name = models.CharField(max_length=255)
    file_size = models.BigIntegerField(help_text="Original unencrypted file size in bytes")
    mime_type = models.CharField(max_length=128, default='application/octet-stream')
    encrypted_file = models.FileField(upload_to='secure_vault/')

    # Cryptographic metadata (envelope encryption)
    encrypted_file_key = models.TextField(help_text="AES-256 data key encrypted with master key")
    key_nonce = models.CharField(max_length=64, help_text="Base64 nonce used to wrap the data key")
    file_nonce = models.CharField(max_length=64, help_text="Base64 nonce used for file AES-GCM encryption")
    sha256_hash = models.CharField(max_length=64, help_text="SHA-256 integrity hash of original plaintext")
    encryption_algorithm = models.CharField(max_length=32, default='AES-256-GCM')

    # Lifecycle and moderation
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    is_blocked = models.BooleanField(default=False)
    block_reason = models.TextField(blank=True, null=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.original_name} - {self.sender.username}"

    def save(self, *args, **kwargs):
        if not self.expires_at:
            self.expires_at = timezone.now() + timedelta(days=1)
        super().save(*args, **kwargs)

    @property
    def is_expired(self) -> bool:
        return timezone.now() >= self.expires_at

    @property
    def time_remaining_display(self) -> str:
        return format_time_remaining(self.expires_at, self.is_expired)

    @property
    def formatted_size(self) -> str:
        size = float(self.file_size)
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"


class FileShare(models.Model):
    """Represents a secure token link or direct receiver assignment for a SecureFile."""

    PERMISSION_VIEW = 'view'
    PERMISSION_DOWNLOAD = 'download'
    PERMISSION_CHOICES = [
        (PERMISSION_VIEW, 'View Only'),
        (PERMISSION_DOWNLOAD, 'View and Download'),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    file = models.ForeignKey(SecureFile, on_delete=models.CASCADE, related_name='shares')
    receiver = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='received_shares',
        null=True,
        blank=True,
    )
    receiver_email = models.EmailField(blank=True, null=True)
    share_token = models.CharField(max_length=64, unique=True, db_index=True)
    permission = models.CharField(max_length=20, choices=PERMISSION_CHOICES, default=PERMISSION_DOWNLOAD)
    password_hash = models.CharField(max_length=128, blank=True, null=True)
    max_downloads = models.PositiveIntegerField(default=0, help_text="0 for unlimited until expiry")
    download_count = models.PositiveIntegerField(default=0)
    expires_at = models.DateTimeField()
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        target = self.receiver.username if self.receiver else (self.receiver_email or "Link Access")
        return f"Share {self.file.original_name} -> {target}"

    def save(self, *args, **kwargs):
        if not self.expires_at:
            self.expires_at = self.file.expires_at if self.file_id else (timezone.now() + timedelta(days=1))
        super().save(*args, **kwargs)

    @property
    def is_expired(self) -> bool:
        return timezone.now() >= self.expires_at or self.file.is_expired

    @property
    def effective_expires_at(self):
        return min(self.expires_at, self.file.expires_at)

    @property
    def can_download(self) -> bool:
        if not self.is_active or self.is_expired or self.file.is_blocked:
            return False
        if self.permission != self.PERMISSION_DOWNLOAD:
            return False
        if self.max_downloads > 0 and self.download_count >= self.max_downloads:
            return False
        return True

    @property
    def time_remaining_display(self) -> str:
        return format_time_remaining(self.effective_expires_at, self.is_expired)


class FileReport(models.Model):
    """Security concern report submitted by a user regarding a shared file."""

    REASON_CHOICES = [
        ('malware', 'Suspected Malware or Virus'),
        ('phishing', 'Phishing or Fraud'),
        ('illegal', 'Inappropriate or Illegal Content'),
        ('copyright', 'Copyright Infringement'),
        ('other', 'Other Security Concern'),
    ]
    STATUS_CHOICES = [
        ('pending', 'Pending Review'),
        ('reviewed', 'Reviewed / Dismissed'),
        ('blocked', 'File Blocked'),
    ]

    file = models.ForeignKey(SecureFile, on_delete=models.CASCADE, related_name='reports')
    reported_by = models.ForeignKey(User, on_delete=models.CASCADE, related_name='reports_filed')
    reason = models.CharField(max_length=64, choices=REASON_CHOICES)
    details = models.TextField()
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    admin_notes = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"Report on {self.file.original_name} by {self.reported_by.username} ({self.get_status_display()})"


class ActivityLog(models.Model):
    """Immutable-style audit trail entry capturing user, action, file, and request context."""

    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='activity_logs')
    action = models.CharField(max_length=64, db_index=True)
    file = models.ForeignKey(SecureFile, on_delete=models.SET_NULL, null=True, blank=True, related_name='file_logs')
    details = models.TextField(blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        username = self.user.username if self.user else "Anonymous"
        return f"[{self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}] {username} - {self.action}"
