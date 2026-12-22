"""
Controller views for the Secure File Sharing System.

Organized by functional area:
    1. Internal helpers
    2. Landing, authentication, profile, and Admin TOTP 2FA
    3. Sender portal (upload/encrypt, manage files, share links)
    4. Receiver portal (dashboard, token access, decrypt/download, reports, logs)
    5. Admin portal (dashboard, users, files, reports, audit logs)
"""

import base64
import os
from datetime import timedelta

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login, logout, update_session_auth_hash
from django.contrib.auth.hashers import check_password, make_password
from django.contrib.auth.models import User
from django.core.files.base import ContentFile
from django.db.models import Q, Sum
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from .crypto import decrypt_data, decrypt_file_key, encrypt_data, encrypt_file_key
from .decorators import admin_required, get_user_role, receiver_required, sender_required
from .forms import (
    CreateShareLinkForm,
    FileReportForm,
    FileUploadForm,
    ProfileUpdateForm,
    RegisterForm,
    RoleLoginForm,
    StyledPasswordChangeForm,
    TOTPVerificationForm,
)
from .models import ActivityLog, FileReport, FileShare, SecureFile, UserProfile
from .utils import (
    generate_qr_code_base64,
    generate_secure_token,
    generate_totp_secret,
    get_totp_uri,
    log_activity,
    sanitize_filename,
    verify_totp_code,
)

DEFAULT_EXPIRY_HOURS = getattr(settings, 'SECURE_SHARE_DEFAULT_EXPIRY_HOURS', 24)


# ==============================================================================
# 1. INTERNAL HELPERS
# ==============================================================================

def _create_share_record(
    secure_file: SecureFile,
    *,
    receiver=None,
    receiver_email=None,
    permission: str = FileShare.PERMISSION_DOWNLOAD,
    access_password: str = '',
    max_downloads: int = 0,
    expires_at=None,
) -> FileShare:
    """Create a FileShare record with a unique high-entropy token."""
    return FileShare.objects.create(
        file=secure_file,
        receiver=receiver,
        receiver_email=receiver_email,
        share_token=generate_secure_token(),
        permission=permission,
        password_hash=make_password(access_password) if access_password else None,
        max_downloads=max_downloads or 0,
        expires_at=expires_at or secure_file.expires_at,
    )


def _remove_vault_file(secure_file: SecureFile) -> None:
    """Delete the physical encrypted blob from storage if present."""
    if not secure_file.encrypted_file:
        return
    try:
        file_path = secure_file.encrypted_file.path
        if os.path.isfile(file_path):
            os.remove(file_path)
    except OSError:
        pass


# ==============================================================================
# 2. LANDING, AUTHENTICATION, PROFILE & ADMIN 2FA VIEWS
# ==============================================================================

def home(request):
    """System overview and role gateway landing page."""
    context = {
        'total_files': SecureFile.objects.count(),
        'active_shares': FileShare.objects.filter(is_active=True, expires_at__gt=timezone.now()).count(),
    }
    return render(request, 'home.html', context)


def sender_login(request):
    """Dedicated login portal for Sender accounts."""
    if request.user.is_authenticated and get_user_role(request.user) == UserProfile.ROLE_SENDER:
        return redirect('sender_dashboard')

    if request.method == 'POST':
        form = RoleLoginForm(request, data=request.POST)
        if form.is_valid():
            user = form.get_user()
            role = get_user_role(user)
            if role not in (UserProfile.ROLE_SENDER, UserProfile.ROLE_ADMIN) and not user.is_superuser:
                messages.error(request, "This account is registered as a Receiver. Please use the Receiver Login portal.")
                return redirect('receiver_login')
            login(request, user)
            log_activity(request, 'LOGIN', details='Logged in through Sender Portal')
            messages.success(request, f"Welcome back, {user.username}.")
            return redirect('sender_dashboard')
        messages.error(request, "Invalid username or password.")
    else:
        form = RoleLoginForm()

    return render(request, 'auth/sender_login.html', {'form': form})


def receiver_login(request):
    """Dedicated login portal for Receiver accounts."""
    if request.user.is_authenticated and get_user_role(request.user) == UserProfile.ROLE_RECEIVER:
        return redirect('receiver_dashboard')

    if request.method == 'POST':
        form = RoleLoginForm(request, data=request.POST)
        if form.is_valid():
            user = form.get_user()
            role = get_user_role(user)
            if role not in (UserProfile.ROLE_RECEIVER, UserProfile.ROLE_ADMIN) and not user.is_superuser:
                messages.error(request, "This account is registered as a Sender. Please use the Sender Login portal.")
                return redirect('sender_login')
            login(request, user)
            log_activity(request, 'LOGIN', details='Logged in through Receiver Portal')
            messages.success(request, f"Welcome back, {user.username}.")
            return redirect('receiver_dashboard')
        messages.error(request, "Invalid username or password.")
    else:
        form = RoleLoginForm()

    return render(request, 'auth/receiver_login.html', {'form': form})


def admin_login(request):
    """Dedicated login portal for System Administrators (Step 1 of 2FA)."""
    if request.user.is_authenticated and (
        get_user_role(request.user) == UserProfile.ROLE_ADMIN or request.user.is_superuser
    ):
        if request.session.get('admin_2fa_verified'):
            return redirect('admin_dashboard')
        return redirect('admin_totp_verify')

    if request.method == 'POST':
        form = RoleLoginForm(request, data=request.POST)
        if form.is_valid():
            user = form.get_user()
            if not user.is_superuser and get_user_role(user) != UserProfile.ROLE_ADMIN:
                messages.error(request, "Access restricted to System Administrators only.")
                return redirect('admin_login')

            login(request, user)
            profile, _ = UserProfile.objects.get_or_create(user=user)
            if profile.role != UserProfile.ROLE_ADMIN:
                profile.role = UserProfile.ROLE_ADMIN
                profile.save(update_fields=['role'])

            if not profile.is_totp_enabled or not profile.totp_secret:
                return redirect('admin_totp_setup')
            return redirect('admin_totp_verify')
        messages.error(request, "Invalid administrator credentials.")
    else:
        form = RoleLoginForm()

    return render(request, 'auth/admin_login.html', {'form': form})


def _handle_role_register(request, role: str, template: str, redirect_name: str, role_label: str):
    """Shared registration flow for Sender and Receiver portals."""
    if request.user.is_authenticated:
        return redirect(redirect_name)

    if request.method == 'POST':
        form = RegisterForm(request.POST)
        if form.is_valid():
            user = form.save(commit=False)
            user.set_password(form.cleaned_data['password'])
            user.save()
            profile, _ = UserProfile.objects.get_or_create(user=user)
            profile.role = role
            profile.save(update_fields=['role'])
            login(request, user)
            log_activity(request, 'REGISTER', details=f"New {role_label} account registered")
            messages.success(request, f"{role_label} account created successfully.")
            return redirect(redirect_name)
    else:
        form = RegisterForm()

    return render(request, template, {'form': form})


def sender_register(request):
    """Registration portal for new Sender accounts."""
    return _handle_role_register(
        request,
        role=UserProfile.ROLE_SENDER,
        template='auth/sender_register.html',
        redirect_name='sender_dashboard',
        role_label='Sender',
    )


def receiver_register(request):
    """Registration portal for new Receiver accounts."""
    return _handle_role_register(
        request,
        role=UserProfile.ROLE_RECEIVER,
        template='auth/receiver_register.html',
        redirect_name='receiver_dashboard',
        role_label='Receiver',
    )


def admin_totp_setup(request):
    """Enroll or reconfigure Google Authenticator TOTP for an administrator."""
    if not request.user.is_authenticated:
        return redirect('admin_login')
    if get_user_role(request.user) != UserProfile.ROLE_ADMIN and not request.user.is_superuser:
        return redirect('home')

    profile = request.user.profile
    secret = request.session.get('pending_totp_secret')
    if not secret:
        secret = generate_totp_secret()
        request.session['pending_totp_secret'] = secret

    qr_code_image = generate_qr_code_base64(get_totp_uri(request.user, secret))

    if request.method == 'POST':
        form = TOTPVerificationForm(request.POST)
        if form.is_valid():
            if verify_totp_code(secret, form.cleaned_data['code']):
                profile.totp_secret = secret
                profile.is_totp_enabled = True
                profile.save(update_fields=['totp_secret', 'is_totp_enabled'])
                request.session['admin_2fa_verified'] = True
                request.session.pop('pending_totp_secret', None)
                log_activity(request, '2FA_SETUP', details='Google Authenticator TOTP enrolled successfully')
                messages.success(request, "Google Authenticator 2FA configured and verified successfully.")
                return redirect('admin_dashboard')
            messages.error(request, "Invalid 6-digit verification code. Please check your authenticator app and try again.")
    else:
        form = TOTPVerificationForm()

    return render(request, 'auth/admin_totp_setup.html', {
        'qr_code_image': qr_code_image,
        'secret': secret,
        'form': form,
    })


def admin_totp_verify(request):
    """Verify the 6-digit Google Authenticator TOTP code during Admin login (Step 2 of 2FA)."""
    if not request.user.is_authenticated:
        return redirect('admin_login')
    if get_user_role(request.user) != UserProfile.ROLE_ADMIN and not request.user.is_superuser:
        return redirect('home')

    profile = request.user.profile
    if not profile.is_totp_enabled or not profile.totp_secret:
        return redirect('admin_totp_setup')

    qr_code_image = generate_qr_code_base64(get_totp_uri(request.user, profile.totp_secret))

    if request.method == 'POST':
        form = TOTPVerificationForm(request.POST)
        if form.is_valid():
            if verify_totp_code(profile.totp_secret, form.cleaned_data['code']):
                request.session['admin_2fa_verified'] = True
                log_activity(request, '2FA_AUTH', details='Google Authenticator TOTP verification succeeded')
                messages.success(request, "Two-factor authentication verified.")
                return redirect('admin_dashboard')
            log_activity(request, '2FA_FAILED', details='Invalid TOTP code entered')
            messages.error(request, "Invalid 6-digit code. Please verify your Google Authenticator app.")
    else:
        form = TOTPVerificationForm()

    return render(request, 'auth/admin_totp_verify.html', {
        'form': form,
        'qr_code_image': qr_code_image,
        'secret': profile.totp_secret,
    })


def logout_view(request):
    """Log out the current user and clear session state (including 2FA verification)."""
    log_activity(request, 'LOGOUT', details='User logged out')
    request.session.flush()
    logout(request)
    messages.info(request, "You have been logged out securely.")
    return redirect('home')


def profile_view(request):
    """Manage the authenticated user's profile details and password."""
    if not request.user.is_authenticated:
        return redirect('home')

    profile_form = ProfileUpdateForm(instance=request.user)
    password_form = StyledPasswordChangeForm(request.user)

    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'update_profile':
            profile_form = ProfileUpdateForm(request.POST, instance=request.user)
            if profile_form.is_valid():
                profile_form.save()
                log_activity(request, 'PROFILE_UPDATE', details='Account details updated')
                messages.success(request, "Profile updated successfully.")
                return redirect('profile')
        elif action == 'change_password':
            password_form = StyledPasswordChangeForm(request.user, request.POST)
            if password_form.is_valid():
                user = password_form.save()
                update_session_auth_hash(request, user)
                log_activity(request, 'PASSWORD_CHANGE', details='Password modified')
                messages.success(request, "Password changed successfully.")
                return redirect('profile')
            messages.error(request, "Please correct the password errors below.")

    return render(request, 'auth/profile.html', {
        'profile_form': profile_form,
        'password_form': password_form,
    })


# ==============================================================================
# 3. SENDER PORTAL VIEWS
# ==============================================================================

@sender_required
def sender_dashboard(request):
    """Sender overview dashboard displaying encrypted file statistics."""
    files = SecureFile.objects.filter(sender=request.user).prefetch_related('shares')
    total_files = files.count()
    active_files_count = sum(1 for f in files if not f.is_expired and not f.is_blocked)
    expired_files_count = total_files - active_files_count

    total_downloads = (
        FileShare.objects.filter(file__sender=request.user).aggregate(total=Sum('download_count'))['total'] or 0
    )

    return render(request, 'sender/dashboard.html', {
        'files': files[:5],
        'total_files': total_files,
        'active_files_count': active_files_count,
        'expired_files_count': expired_files_count,
        'total_downloads': total_downloads,
    })


@sender_required
def upload_file(request):
    """
    Encrypt an uploaded file in memory with AES-256-GCM before saving to disk.

    Default validity is 24 hours (1 day). Only ciphertext (.enc) is persisted.
    """
    if request.method == 'POST':
        form = FileUploadForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded_file = form.cleaned_data['file']
            expiry_hours = form.cleaned_data.get('expiry_hours') or DEFAULT_EXPIRY_HOURS

            # Read raw bytes into memory; plaintext is never written to disk
            raw_bytes = uploaded_file.read()
            original_name = sanitize_filename(uploaded_file.name)
            content_type = uploaded_file.content_type or 'application/octet-stream'

            # Encrypt payload with a fresh 256-bit AES key and wrap that key
            enc = encrypt_data(raw_bytes)
            enc_key_b64, key_nonce_b64 = encrypt_file_key(enc['key'])
            file_nonce_b64 = base64.b64encode(enc['nonce']).decode('utf-8')
            expires_at = timezone.now() + timedelta(hours=expiry_hours)

            secure_file = SecureFile.objects.create(
                sender=request.user,
                original_name=original_name,
                file_size=len(raw_bytes),
                mime_type=content_type,
                encrypted_file=ContentFile(enc['ciphertext'], name=f"{original_name}.enc"),
                encrypted_file_key=enc_key_b64,
                key_nonce=key_nonce_b64,
                file_nonce=file_nonce_b64,
                sha256_hash=enc['sha256'],
                encryption_algorithm='AES-256-GCM',
                expires_at=expires_at,
            )

            _create_share_record(
                secure_file,
                receiver=form.cleaned_data.get('share_with_receiver'),
                receiver_email=form.cleaned_data.get('receiver_email'),
                permission=form.cleaned_data.get('permission'),
                access_password=form.cleaned_data.get('access_password') or '',
                max_downloads=form.cleaned_data.get('max_downloads') or 0,
                expires_at=expires_at,
            )

            log_activity(
                request,
                'FILE_UPLOAD_ENCRYPT',
                file=secure_file,
                details=f"File '{original_name}' encrypted with AES-256-GCM (Size: {secure_file.formatted_size}, Expiry: {expiry_hours}h)",
            )
            messages.success(request, f"File '{original_name}' encrypted and uploaded successfully.")
            return redirect('sender_file_detail', file_id=secure_file.id)
    else:
        form = FileUploadForm()

    return render(request, 'sender/upload.html', {'form': form})


@sender_required
def manage_shared_files(request):
    """List and manage all files uploaded by the current sender."""
    files = SecureFile.objects.filter(sender=request.user).prefetch_related('shares')
    return render(request, 'sender/manage_files.html', {'files': files})


@sender_required
def sender_file_detail(request, file_id):
    """Show cryptographic metadata, active share links, and activity logs for a file."""
    secure_file = get_object_or_404(SecureFile, id=file_id, sender=request.user)
    return render(request, 'sender/file_detail.html', {
        'file': secure_file,
        'shares': secure_file.shares.all(),
        'logs': secure_file.file_logs.all()[:15],
        'create_share_form': CreateShareLinkForm(),
    })


@sender_required
@require_POST
def create_file_share(request, file_id):
    """Generate an additional secure share link for an existing active file."""
    secure_file = get_object_or_404(SecureFile, id=file_id, sender=request.user)
    if secure_file.is_blocked:
        messages.error(request, "This file has been blocked by system administrators.")
        return redirect('sender_file_detail', file_id=file_id)
    if secure_file.is_expired:
        messages.error(request, "Cannot create a new link for an expired file.")
        return redirect('sender_file_detail', file_id=file_id)

    form = CreateShareLinkForm(request.POST)
    if form.is_valid():
        expiry_hours = form.cleaned_data.get('expiry_hours') or DEFAULT_EXPIRY_HOURS
        requested_expiry = timezone.now() + timedelta(hours=expiry_hours)
        # Do not allow a share link to outlive the encrypted file itself
        expires_at = min(requested_expiry, secure_file.expires_at)

        share = _create_share_record(
            secure_file,
            receiver=form.cleaned_data.get('receiver'),
            receiver_email=form.cleaned_data.get('receiver_email'),
            permission=form.cleaned_data.get('permission'),
            access_password=form.cleaned_data.get('access_password') or '',
            max_downloads=form.cleaned_data.get('max_downloads') or 0,
            expires_at=expires_at,
        )

        log_activity(
            request,
            'FILE_SHARE_CREATED',
            file=secure_file,
            details=f"Share link created (Token: {share.share_token[:8]}..., Permission: {share.permission})",
        )
        messages.success(request, "New secure share link generated.")
    else:
        messages.error(request, "Could not create share link. Please check the form fields.")

    return redirect('sender_file_detail', file_id=file_id)


@sender_required
@require_POST
def revoke_share(request, share_id):
    """Deactivate a specific share link owned by the sender."""
    share = get_object_or_404(FileShare, id=share_id, file__sender=request.user)
    share.is_active = False
    share.save(update_fields=['is_active'])
    log_activity(request, 'FILE_SHARE_REVOKED', file=share.file, details=f"Share link {share.share_token[:8]} revoked")
    messages.success(request, "Share link has been revoked.")
    return redirect('sender_file_detail', file_id=share.file.id)


@sender_required
@require_POST
def delete_file(request, file_id):
    """Permanently delete an encrypted vault file and all associated share links."""
    secure_file = get_object_or_404(SecureFile, id=file_id, sender=request.user)
    file_name = secure_file.original_name
    _remove_vault_file(secure_file)
    log_activity(request, 'FILE_DELETED', details=f"File '{file_name}' permanently deleted by sender")
    secure_file.delete()
    messages.success(request, f"File '{file_name}' deleted permanently.")
    return redirect('manage_shared_files')


# ==============================================================================
# 4. RECEIVER PORTAL & SHARED LINK VIEWS
# ==============================================================================

@receiver_required
def receiver_dashboard(request):
    """Receiver dashboard listing shares assigned by account or email address."""
    share_filter = Q(receiver=request.user)
    if request.user.email:
        share_filter |= Q(receiver_email__iexact=request.user.email)

    shares = FileShare.objects.filter(share_filter).select_related('file', 'file__sender')
    active_shares_count = sum(1 for s in shares if s.can_download)

    return render(request, 'receiver/dashboard.html', {
        'shares': shares,
        'active_shares_count': active_shares_count,
        'total_shares_count': shares.count(),
    })


def access_shared_file(request, token):
    """Verify file status, expiry, and optional passkey before showing file details."""
    share = get_object_or_404(FileShare.objects.select_related('file', 'file__sender'), share_token=token)
    secure_file = share.file

    if secure_file.is_blocked:
        return render(request, 'receiver/access_blocked.html', {
            'file': secure_file,
            'reason': secure_file.block_reason or 'This file has been blocked by security administration.',
        })

    if share.is_expired or not share.is_active:
        return render(request, 'receiver/access_expired.html', {
            'file': secure_file,
            'share': share,
        })

    if share.password_hash and not request.session.get(f'share_pwd_{share.id}'):
        if request.method == 'POST':
            entered_password = request.POST.get('access_password', '')
            if check_password(entered_password, share.password_hash):
                request.session[f'share_pwd_{share.id}'] = True
                return redirect('access_shared_file', token=token)
            messages.error(request, "Incorrect passkey. Please try again.")
        return render(request, 'receiver/password_prompt.html', {'share': share, 'file': secure_file})

    log_activity(request, 'FILE_VIEW', file=secure_file, details=f"Viewed file '{secure_file.original_name}' via token")

    return render(request, 'receiver/file_detail.html', {
        'share': share,
        'file': secure_file,
        'report_form': FileReportForm(),
    })


def download_file(request, token):
    """Decrypt an encrypted vault file in memory with AES-256-GCM and stream to the receiver."""
    share = get_object_or_404(FileShare.objects.select_related('file'), share_token=token)
    secure_file = share.file

    if secure_file.is_blocked:
        messages.error(request, "File access blocked by system administrator.")
        return redirect('access_shared_file', token=token)

    if share.is_expired:
        messages.error(request, "File access expired.")
        return redirect('access_shared_file', token=token)

    if not share.can_download:
        messages.error(request, "Download limit reached, link revoked, or permission is view-only.")
        return redirect('access_shared_file', token=token)

    if share.password_hash and not request.session.get(f'share_pwd_{share.id}'):
        return redirect('access_shared_file', token=token)

    try:
        file_key = decrypt_file_key(secure_file.encrypted_file_key, secure_file.key_nonce)
        with secure_file.encrypted_file.open('rb') as vault_file:
            ciphertext = vault_file.read()

        file_nonce = base64.b64decode(secure_file.file_nonce)
        decrypted_bytes = decrypt_data(
            ciphertext=ciphertext,
            key=file_key,
            nonce=file_nonce,
            expected_hash=secure_file.sha256_hash,
        )

        share.download_count += 1
        share.save(update_fields=['download_count'])

        log_activity(
            request,
            'FILE_DECRYPT_DOWNLOAD',
            file=secure_file,
            details=f"Decrypted and downloaded '{secure_file.original_name}' using AES-256-GCM",
        )

        safe_name = sanitize_filename(secure_file.original_name)
        response = HttpResponse(decrypted_bytes, content_type=secure_file.mime_type)
        response['Content-Disposition'] = f'attachment; filename="{safe_name}"'
        response['Content-Length'] = len(decrypted_bytes)
        return response

    except Exception as exc:
        log_activity(request, 'DECRYPT_FAILURE', file=secure_file, details=f"Decryption failed: {exc}")
        messages.error(request, f"Decryption error: Failed to decrypt file securely ({exc}).")
        return redirect('access_shared_file', token=token)


@require_POST
def report_file(request, token):
    """Submit a security report for a shared file to system administrators."""
    share = get_object_or_404(FileShare, share_token=token)
    if not request.user.is_authenticated:
        messages.warning(request, "Please log in to report a security issue.")
        return redirect('receiver_login')

    form = FileReportForm(request.POST)
    if form.is_valid():
        report = form.save(commit=False)
        report.file = share.file
        report.reported_by = request.user
        report.save()

        log_activity(
            request,
            'FILE_REPORTED',
            file=share.file,
            details=f"Reported for: {report.get_reason_display()}",
        )
        messages.success(request, "Security report submitted. System administrators have been notified.")
    else:
        messages.error(request, "Failed to submit report. Please fill all fields.")

    return redirect('access_shared_file', token=token)


@receiver_required
def receiver_activity_logs(request):
    """Display the authenticated receiver's recent activity audit trail."""
    logs = ActivityLog.objects.filter(user=request.user).select_related('file')[:50]
    return render(request, 'receiver/activity_logs.html', {'logs': logs})


# ==============================================================================
# 5. ADMIN PORTAL VIEWS (ALL PROTECTED BY GOOGLE AUTHENTICATOR 2FA)
# ==============================================================================

@admin_required
def admin_dashboard(request):
    """Central administrative dashboard with system metrics and live audit stream."""
    context = {
        'total_users': User.objects.count(),
        'senders_count': UserProfile.objects.filter(role=UserProfile.ROLE_SENDER).count(),
        'receivers_count': UserProfile.objects.filter(role=UserProfile.ROLE_RECEIVER).count(),
        'total_files': SecureFile.objects.count(),
        'blocked_files_count': SecureFile.objects.filter(is_blocked=True).count(),
        'pending_reports_count': FileReport.objects.filter(status='pending').count(),
        'recent_logs': ActivityLog.objects.select_related('user', 'user__profile', 'file')[:15],
        'recent_reports': FileReport.objects.select_related('file', 'reported_by').filter(status='pending')[:5],
    }
    return render(request, 'admin_portal/dashboard.html', context)


@admin_required
def admin_users(request):
    """List all user accounts with assigned roles and 2FA status."""
    users = User.objects.select_related('profile').order_by('-date_joined')
    return render(request, 'admin_portal/users.html', {'users': users})


@admin_required
@require_POST
def admin_toggle_user_status(request, user_id):
    """Activate or deactivate a non-self user account."""
    target_user = get_object_or_404(User, id=user_id)
    if target_user == request.user:
        messages.error(request, "Cannot modify your own administrative status.")
        return redirect('admin_users')

    target_user.is_active = not target_user.is_active
    target_user.save(update_fields=['is_active'])

    status_label = "activated" if target_user.is_active else "deactivated"
    log_activity(request, 'USER_STATUS_CHANGE', details=f"User '{target_user.username}' {status_label} by admin")
    messages.success(request, f"User '{target_user.username}' {status_label}.")
    return redirect('admin_users')


@admin_required
def admin_files(request):
    """List all encrypted files stored in the vault for moderation."""
    files = SecureFile.objects.select_related('sender').all()
    return render(request, 'admin_portal/files.html', {'files': files})


@admin_required
@require_POST
def admin_toggle_file_block(request, file_id):
    """Block or unblock a file across all share links."""
    secure_file = get_object_or_404(SecureFile, id=file_id)
    secure_file.is_blocked = not secure_file.is_blocked
    secure_file.block_reason = (
        "Flagged by System Administrator for security violation." if secure_file.is_blocked else ""
    )
    secure_file.save(update_fields=['is_blocked', 'block_reason'])

    action_label = "BLOCKED" if secure_file.is_blocked else "UNBLOCKED"
    log_activity(
        request,
        f'FILE_{action_label}',
        file=secure_file,
        details=f"Admin {action_label.lower()} file '{secure_file.original_name}'",
    )
    messages.success(request, f"File '{secure_file.original_name}' is now {action_label.lower()}.")
    return redirect('admin_files')


@admin_required
@require_POST
def admin_delete_file(request, file_id):
    """Permanently delete a vault file as an administrator."""
    secure_file = get_object_or_404(SecureFile, id=file_id)
    file_name = secure_file.original_name
    _remove_vault_file(secure_file)
    secure_file.delete()
    log_activity(request, 'FILE_DELETED', details=f"Admin permanently deleted file '{file_name}'")
    messages.success(request, f"File '{file_name}' deleted.")
    return redirect('admin_files')


@admin_required
def admin_reports(request):
    """Display all receiver-submitted security incident reports."""
    reports = FileReport.objects.select_related('file', 'file__sender', 'reported_by').all()
    return render(request, 'admin_portal/reports.html', {'reports': reports})


@admin_required
@require_POST
def admin_resolve_report(request, report_id):
    """Resolve a pending security report by blocking the file or dismissing it."""
    report = get_object_or_404(FileReport, id=report_id)
    action = request.POST.get('action')

    if action == 'block':
        report.status = 'blocked'
        report.file.is_blocked = True
        report.file.block_reason = f"Blocked after security review: {report.get_reason_display()}"
        report.file.save(update_fields=['is_blocked', 'block_reason'])
        report.admin_notes = request.POST.get('admin_notes', 'Blocked file upon report review.')
        report.save(update_fields=['status', 'admin_notes', 'updated_at'])
        log_activity(request, 'FILE_BLOCKED', file=report.file, details=f"Blocked via report #{report.id}")
        messages.success(request, "Report resolved: File blocked.")
    elif action == 'dismiss':
        report.status = 'reviewed'
        report.admin_notes = request.POST.get('admin_notes', 'Report reviewed and dismissed as false positive.')
        report.save(update_fields=['status', 'admin_notes', 'updated_at'])
        messages.info(request, "Report dismissed.")

    return redirect('admin_reports')


@admin_required
def admin_audit_logs(request):
    """Display system-wide activity logs with optional action filtering."""
    action_filter = request.GET.get('action', '')
    queryset = ActivityLog.objects.select_related('user', 'user__profile', 'file')
    if action_filter:
        queryset = queryset.filter(action=action_filter)

    return render(request, 'admin_portal/audit_logs.html', {
        'logs': queryset[:100],
        'actions': ActivityLog.objects.values_list('action', flat=True).distinct().order_by('action'),
        'current_action': action_filter,
    })


@admin_required
def admin_totp_reconfigure(request):
    """Start re-enrollment of Google Authenticator 2FA with a fresh secret."""
    request.session['pending_totp_secret'] = generate_totp_secret()
    return redirect('admin_totp_setup')
