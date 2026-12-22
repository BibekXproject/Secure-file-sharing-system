from django.contrib import admin
from .models import UserProfile, SecureFile, FileShare, FileReport, ActivityLog

@admin.register(UserProfile)
class UserProfileAdmin(admin.ModelAdmin):
    list_display = ('user', 'role', 'is_totp_enabled', 'created_at')
    list_filter = ('role', 'is_totp_enabled')
    search_fields = ('user__username', 'user__email')

@admin.register(SecureFile)
class SecureFileAdmin(admin.ModelAdmin):
    list_display = ('original_name', 'sender', 'formatted_size', 'created_at', 'expires_at', 'is_blocked')
    list_filter = ('is_blocked', 'encryption_algorithm')
    search_fields = ('original_name', 'sender__username')

@admin.register(FileShare)
class FileShareAdmin(admin.ModelAdmin):
    list_display = ('file', 'receiver', 'share_token', 'permission', 'download_count', 'is_active', 'expires_at')
    list_filter = ('permission', 'is_active')
    search_fields = ('share_token', 'file__original_name', 'receiver__username')

@admin.register(FileReport)
class FileReportAdmin(admin.ModelAdmin):
    list_display = ('file', 'reported_by', 'reason', 'status', 'created_at')
    list_filter = ('status', 'reason')
    search_fields = ('file__original_name', 'reported_by__username')

@admin.register(ActivityLog)
class ActivityLogAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'user', 'action', 'file', 'ip_address')
    list_filter = ('action',)
    search_fields = ('user__username', 'action', 'details')
