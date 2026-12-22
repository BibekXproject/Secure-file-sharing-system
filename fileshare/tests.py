"""
Automated unit and integration tests for the Secure File Sharing System.

Uses an isolated temporary MEDIA_ROOT so running tests never pollutes media/secure_vault/.
"""

import os
import shutil
import tempfile
from datetime import timedelta

import pyotp
from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from .crypto import decrypt_data, decrypt_file_key, encrypt_data, encrypt_file_key
from .models import FileReport, FileShare, SecureFile, UserProfile
from .utils import sanitize_filename

TEMP_MEDIA_ROOT = tempfile.mkdtemp(prefix='secureshare_test_media_')


def tearDownModule():
    shutil.rmtree(TEMP_MEDIA_ROOT, ignore_errors=True)


class CryptographicEngineTests(TestCase):
    def test_aes_256_gcm_roundtrip(self):
        """Data encrypted with AES-256-GCM decrypts accurately and matches SHA-256."""
        original_data = b"Enterprise grade payload verification string for AES-256-GCM test."
        result = encrypt_data(original_data)

        self.assertEqual(len(result['key']), 32)  # 256 bits
        decrypted = decrypt_data(
            result['ciphertext'],
            result['key'],
            result['nonce'],
            expected_hash=result['sha256'],
        )
        self.assertEqual(original_data, decrypted)

    def test_tampered_ciphertext_fails(self):
        """Modifying even a single byte in AES-GCM ciphertext fails authentication."""
        result = encrypt_data(b"Untampered data")
        tampered = bytearray(result['ciphertext'])
        tampered[0] ^= 0xFF

        with self.assertRaises(Exception):
            decrypt_data(bytes(tampered), result['key'], result['nonce'], result['sha256'])

    def test_key_wrapping_master_key(self):
        """File data keys round-trip cleanly through Master Key wrapping."""
        raw_key = os.urandom(32)
        enc_b64, nonce_b64 = encrypt_file_key(raw_key)
        self.assertEqual(raw_key, decrypt_file_key(enc_b64, nonce_b64))

    def test_filename_sanitization(self):
        """Uploaded filenames strip traversal segments and header-injection characters."""
        self.assertEqual(sanitize_filename('../../etc/passwd'), 'passwd')
        self.assertEqual(sanitize_filename('report"\r\n.pdf'), 'report.pdf')


class RoleAuthenticationAndTOTPTests(TestCase):
    def setUp(self):
        self.client = Client()

        self.sender_user = User.objects.create_user(
            username='alice_sender', password='TestPassword123!', email='alice@test.com'
        )
        self.sender_user.profile.role = UserProfile.ROLE_SENDER
        self.sender_user.profile.save()

        self.receiver_user = User.objects.create_user(
            username='bob_receiver', password='TestPassword123!', email='bob@test.com'
        )
        self.receiver_user.profile.role = UserProfile.ROLE_RECEIVER
        self.receiver_user.profile.save()

        self.admin_user = User.objects.create_user(
            username='charlie_admin',
            password='TestPassword123!',
            email='admin@test.com',
            is_superuser=True,
        )
        self.admin_profile = self.admin_user.profile
        self.admin_profile.role = UserProfile.ROLE_ADMIN
        self.admin_profile.totp_secret = pyotp.random_base32()
        self.admin_profile.is_totp_enabled = True
        self.admin_profile.save()

    def test_sender_login_restriction(self):
        """Receiver attempting to use the Sender login portal is redirected."""
        response = self.client.post(reverse('sender_login'), {
            'username': 'bob_receiver',
            'password': 'TestPassword123!',
        })
        self.assertRedirects(response, reverse('receiver_login'))

    def test_admin_totp_two_factor_flow(self):
        """Admin login requires password verification followed by 6-digit TOTP."""
        response = self.client.post(reverse('admin_login'), {
            'username': 'charlie_admin',
            'password': 'TestPassword123!',
        })
        self.assertRedirects(response, reverse('admin_totp_verify'))

        # Dashboard must remain locked until 2FA succeeds
        self.assertRedirects(self.client.get(reverse('admin_dashboard')), reverse('admin_totp_verify'))

        current_code = pyotp.TOTP(self.admin_profile.totp_secret).now()
        resp_totp = self.client.post(reverse('admin_totp_verify'), {'code': current_code})
        self.assertRedirects(resp_totp, reverse('admin_dashboard'))
        self.assertEqual(self.client.get(reverse('admin_dashboard')).status_code, 200)


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class FileLifecycleAndExpiryTests(TestCase):
    def setUp(self):
        self.client = Client()

        self.sender = User.objects.create_user(username='sender1', password='TestPassword123!')
        self.sender.profile.role = UserProfile.ROLE_SENDER
        self.sender.profile.save()

        self.receiver = User.objects.create_user(username='receiver1', password='TestPassword123!', email='')
        self.receiver.profile.role = UserProfile.ROLE_RECEIVER
        self.receiver.profile.save()

    def test_file_upload_encryption_download_sum_and_24h_expiry(self):
        """Sender encrypts a file, downloads accumulate accurately, and expiry locks access."""
        self.client.login(username='sender1', password='TestPassword123!')

        file_content = b"Confidential business document content."
        upload_file = SimpleUploadedFile("secret_memo.txt", file_content, content_type="text/plain")

        response = self.client.post(reverse('upload_file'), {
            'file': upload_file,
            'expiry_hours': 24,
            'permission': FileShare.PERMISSION_DOWNLOAD,
            'max_downloads': 5,
        })
        self.assertEqual(response.status_code, 302)

        secure_file = SecureFile.objects.get(original_name='secret_memo.txt')
        self.assertFalse(secure_file.is_expired)
        self.assertEqual(secure_file.encryption_algorithm, 'AES-256-GCM')

        share = secure_file.shares.first()
        self.assertTrue(share.can_download)

        # Download twice and verify dashboard sums download_count properly
        for _ in range(2):
            dl = self.client.get(reverse('download_file', kwargs={'token': share.share_token}))
            self.assertEqual(dl.status_code, 200)
            self.assertEqual(dl.content, file_content)

        dash = self.client.get(reverse('sender_dashboard'))
        self.assertEqual(dash.context['total_downloads'], 2)

        # Simulate expiration beyond 24 hours
        expired_time = timezone.now() - timedelta(minutes=10)
        share.expires_at = expired_time
        share.save()
        secure_file.expires_at = expired_time
        secure_file.save()

        self.assertTrue(share.is_expired)
        self.assertFalse(share.can_download)

        expired_resp = self.client.get(reverse('download_file', kwargs={'token': share.share_token}))
        self.assertRedirects(expired_resp, reverse('access_shared_file', kwargs={'token': share.share_token}))

    def test_empty_email_receiver_does_not_see_unaddressed_shares(self):
        """A receiver with an empty email must not see public or blank-email shares."""
        self.client.login(username='sender1', password='TestPassword123!')
        upload_file = SimpleUploadedFile("public.txt", b"hello", content_type="text/plain")
        self.client.post(reverse('upload_file'), {
            'file': upload_file,
            'permission': FileShare.PERMISSION_DOWNLOAD,
            'receiver_email': '',
        })
        self.client.logout()

        self.client.login(username='receiver1', password='TestPassword123!')
        dash = self.client.get(reverse('receiver_dashboard'))
        self.assertEqual(dash.context['total_shares_count'], 0)

    def test_password_protected_share_unlock(self):
        """Passkey-protected share requires the passkey before viewing or downloading."""
        self.client.login(username='sender1', password='TestPassword123!')
        upload_file = SimpleUploadedFile("locked.txt", b"secret bytes", content_type="text/plain")
        self.client.post(reverse('upload_file'), {
            'file': upload_file,
            'permission': FileShare.PERMISSION_DOWNLOAD,
            'access_password': 'VaultKey99!',
        })
        share = SecureFile.objects.get(original_name='locked.txt').shares.first()

        # Without passkey, GET prompts for passkey and download redirects
        prompt = self.client.get(reverse('access_shared_file', kwargs={'token': share.share_token}))
        self.assertContains(prompt, "Passkey Protected Link")
        self.assertRedirects(
            self.client.get(reverse('download_file', kwargs={'token': share.share_token})),
            reverse('access_shared_file', kwargs={'token': share.share_token}),
        )

        # Unlock with passkey and download
        unlock = self.client.post(
            reverse('access_shared_file', kwargs={'token': share.share_token}),
            {'access_password': 'VaultKey99!'},
        )
        self.assertRedirects(unlock, reverse('access_shared_file', kwargs={'token': share.share_token}))
        dl = self.client.get(reverse('download_file', kwargs={'token': share.share_token}))
        self.assertEqual(dl.content, b"secret bytes")

    def test_destructive_endpoints_require_post(self):
        """GET requests to delete/revoke endpoints must return 405 Method Not Allowed."""
        self.client.login(username='sender1', password='TestPassword123!')
        upload_file = SimpleUploadedFile("keep_me.txt", b"safe", content_type="text/plain")
        self.client.post(reverse('upload_file'), {
            'file': upload_file,
            'permission': FileShare.PERMISSION_DOWNLOAD,
        })
        secure_file = SecureFile.objects.get(original_name='keep_me.txt')
        share = secure_file.shares.first()

        self.assertEqual(self.client.get(reverse('delete_file', kwargs={'file_id': secure_file.id})).status_code, 405)
        self.assertEqual(self.client.get(reverse('revoke_share', kwargs={'share_id': share.id})).status_code, 405)
        self.assertTrue(SecureFile.objects.filter(id=secure_file.id).exists())

    def test_reporting_and_blocking_file(self):
        """Receiver reports a file and an authenticated admin blocks it."""
        self.client.login(username='sender1', password='TestPassword123!')
        upload_file = SimpleUploadedFile("suspicious.exe", b"binary data", content_type="application/octet-stream")
        self.client.post(reverse('upload_file'), {
            'file': upload_file,
            'expiry_hours': 24,
            'permission': FileShare.PERMISSION_DOWNLOAD,
        })
        secure_file = SecureFile.objects.get(original_name='suspicious.exe')
        share = secure_file.shares.first()

        self.client.login(username='receiver1', password='TestPassword123!')
        report_resp = self.client.post(reverse('report_file', kwargs={'token': share.share_token}), {
            'reason': 'malware',
            'details': 'Antivirus flagged suspicious payload.',
        })
        self.assertRedirects(report_resp, reverse('access_shared_file', kwargs={'token': share.share_token}))

        report = FileReport.objects.get(file=secure_file)
        self.assertEqual(report.reason, 'malware')

        admin = User.objects.create_superuser(
            username='superadmin', password='AdminPassword123!', email='admin@test.com'
        )
        admin.profile.role = UserProfile.ROLE_ADMIN
        admin.profile.totp_secret = pyotp.random_base32()
        admin.profile.is_totp_enabled = True
        admin.profile.save()

        self.client.login(username='superadmin', password='AdminPassword123!')
        session = self.client.session
        session['admin_2fa_verified'] = True
        session.save()

        block_resp = self.client.post(reverse('admin_resolve_report', kwargs={'report_id': report.id}), {
            'action': 'block',
            'admin_notes': 'Confirmed dangerous payload.',
        })
        self.assertRedirects(block_resp, reverse('admin_reports'))

        secure_file.refresh_from_db()
        self.assertTrue(secure_file.is_blocked)

        access_resp = self.client.get(reverse('access_shared_file', kwargs={'token': share.share_token}))
        self.assertContains(access_resp, "This file has been blocked by Security Administration")
