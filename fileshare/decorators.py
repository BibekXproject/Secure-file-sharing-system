"""
Role-based access control decorators for Sender, Receiver, and Admin portals.
"""

from functools import wraps

from django.contrib import messages
from django.shortcuts import redirect

from .models import UserProfile


def get_user_role(user) -> str | None:
    """Safely return the role string from a user's profile, or None if missing."""
    profile = getattr(user, 'profile', None)
    return profile.role if profile else None


def sender_required(view_func):
    """Allow access only to authenticated Sender or Admin accounts."""
    @wraps(view_func)
    def _wrapped_view(request, *args, **kwargs):
        if not request.user.is_authenticated:
            messages.warning(request, "Authentication required. Please log in as a Sender.")
            return redirect('sender_login')

        role = get_user_role(request.user)
        if role not in (UserProfile.ROLE_SENDER, UserProfile.ROLE_ADMIN) and not request.user.is_superuser:
            messages.error(request, "Access restricted. This section requires a Sender account.")
            return redirect('receiver_dashboard' if role == UserProfile.ROLE_RECEIVER else 'home')
        return view_func(request, *args, **kwargs)
    return _wrapped_view


def receiver_required(view_func):
    """Allow access only to authenticated Receiver or Admin accounts."""
    @wraps(view_func)
    def _wrapped_view(request, *args, **kwargs):
        if not request.user.is_authenticated:
            messages.warning(request, "Authentication required. Please log in as a Receiver.")
            return redirect('receiver_login')

        role = get_user_role(request.user)
        if role not in (UserProfile.ROLE_RECEIVER, UserProfile.ROLE_ADMIN) and not request.user.is_superuser:
            messages.error(request, "Access restricted. This section requires a Receiver account.")
            return redirect('sender_dashboard' if role == UserProfile.ROLE_SENDER else 'home')
        return view_func(request, *args, **kwargs)
    return _wrapped_view


def admin_required(view_func):
    """Allow access only to Administrators who have completed Google Authenticator 2FA."""
    @wraps(view_func)
    def _wrapped_view(request, *args, **kwargs):
        if not request.user.is_authenticated:
            messages.warning(request, "Administrator authentication required.")
            return redirect('admin_login')

        role = get_user_role(request.user)
        if role != UserProfile.ROLE_ADMIN and not request.user.is_superuser:
            messages.error(request, "Access denied. Administrator privileges required.")
            return redirect('home')

        if not request.session.get('admin_2fa_verified'):
            return redirect('admin_totp_verify')
        return view_func(request, *args, **kwargs)
    return _wrapped_view
