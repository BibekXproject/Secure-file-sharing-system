"""
Seed initial demo users, roles, and a test AES-256 encrypted file.
"""
import os
import django
from datetime import timedelta

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'secure_share.settings')
django.setup()

from django.contrib.auth.models import User
from django.utils import timezone
from django.core.files.base import ContentFile
from fileshare.models import UserProfile, SecureFile, FileShare, ActivityLog
from fileshare.crypto import encrypt_data, encrypt_file_key
from fileshare.utils import generate_secure_token, generate_totp_secret

def seed():
    print("Seeding initial users and cryptographic demonstration data...")

    # 1. Admin User
    admin_user, created = User.objects.get_or_create(username='admin', defaults={'email': 'admin@securevault.local', 'is_staff': True, 'is_superuser': True})
    admin_user.set_password('admin123')
    admin_user.save()
    admin_profile, _ = UserProfile.objects.get_or_create(user=admin_user)
    admin_profile.role = UserProfile.ROLE_ADMIN
    if not admin_profile.totp_secret:
        admin_profile.totp_secret = generate_totp_secret()
        admin_profile.is_totp_enabled = True
    admin_profile.save()
    print(f"Admin User: 'admin' / 'admin123' (TOTP Secret: {admin_profile.totp_secret})")

    # 2. Sender User
    sender_user, created = User.objects.get_or_create(username='sender_alice', defaults={'email': 'alice@organization.com'})
    sender_user.set_password('SenderPass123!')
    sender_user.save()
    sender_profile, _ = UserProfile.objects.get_or_create(user=sender_user)
    sender_profile.role = UserProfile.ROLE_SENDER
    sender_profile.save()
    print("Sender User: 'sender_alice' / 'SenderPass123!'")

    # 3. Receiver User
    receiver_user, created = User.objects.get_or_create(username='receiver_bob', defaults={'email': 'bob@organization.com'})
    receiver_user.set_password('ReceiverPass123!')
    receiver_user.save()
    receiver_profile, _ = UserProfile.objects.get_or_create(user=receiver_user)
    receiver_profile.role = UserProfile.ROLE_RECEIVER
    receiver_profile.save()
    print("Receiver User: 'receiver_bob' / 'ReceiverPass123!'")

    # 4. Create an AES-256 Encrypted Sample File
    raw_payload = b"CONFIDENTIAL FINANCIAL AUDIT AND COMPLIANCE REPORT 2026\nProtected under AES-256-GCM symmetric encryption.\nIntegrity guaranteed."
    enc_res = encrypt_data(raw_payload)
    enc_key_b64, key_nonce_b64 = encrypt_file_key(enc_res['key'])
    import base64
    file_nonce_b64 = base64.b64encode(enc_res['nonce']).decode('utf-8')

    sample_file_name = "Financial_Audit_Report.pdf"
    expires_at = timezone.now() + timedelta(days=1)

    secure_file, created = SecureFile.objects.get_or_create(
        original_name=sample_file_name,
        defaults={
            'sender': sender_user,
            'file_size': len(raw_payload),
            'mime_type': 'application/pdf',
            'encrypted_file': ContentFile(enc_res['ciphertext'], name=f"{sample_file_name}.enc"),
            'encrypted_file_key': enc_key_b64,
            'key_nonce': key_nonce_b64,
            'file_nonce': file_nonce_b64,
            'sha256_hash': enc_res['sha256'],
            'encryption_algorithm': 'AES-256-GCM',
            'expires_at': expires_at,
        }
    )

    # Create share link for receiver_bob
    token = generate_secure_token()
    share, _ = FileShare.objects.get_or_create(
        file=secure_file,
        receiver=receiver_user,
        defaults={
            'share_token': token,
            'permission': FileShare.PERMISSION_DOWNLOAD,
            'expires_at': expires_at,
        }
    )

    ActivityLog.objects.get_or_create(
        action='FILE_UPLOAD_ENCRYPT',
        file=secure_file,
        defaults={
            'user': sender_user,
            'details': f"Sample file '{sample_file_name}' encrypted with AES-256-GCM",
            'ip_address': '127.0.0.1'
        }
    )

    print(f"Sample Encrypted File Created: {sample_file_name}")
    print(f"Share Token: {share.share_token}")
    print("Seeding completed successfully.")

if __name__ == '__main__':
    seed()
