from django.urls import path
from . import views

urlpatterns = [
    # Gateway & Public Routes
    path('', views.home, name='home'),
    path('profile/', views.profile_view, name='profile'),
    path('logout/', views.logout_view, name='logout'),

    # Role Specific Authentication
    path('login/sender/', views.sender_login, name='sender_login'),
    path('login/receiver/', views.receiver_login, name='receiver_login'),
    path('login/admin/', views.admin_login, name='admin_login'),
    path('register/sender/', views.sender_register, name='sender_register'),
    path('register/receiver/', views.receiver_register, name='receiver_register'),

    # Admin 2FA (Google Authenticator)
    path('admin-portal/2fa-setup/', views.admin_totp_setup, name='admin_totp_setup'),
    path('admin-portal/2fa-verify/', views.admin_totp_verify, name='admin_totp_verify'),
    path('admin-portal/2fa-reconfigure/', views.admin_totp_reconfigure, name='admin_totp_reconfigure'),

    # Sender Portal
    path('sender/dashboard/', views.sender_dashboard, name='sender_dashboard'),
    path('sender/upload/', views.upload_file, name='upload_file'),
    path('sender/files/', views.manage_shared_files, name='manage_shared_files'),
    path('sender/file/<uuid:file_id>/', views.sender_file_detail, name='sender_file_detail'),
    path('sender/file/<uuid:file_id>/share/', views.create_file_share, name='create_file_share'),
    path('sender/share/<uuid:share_id>/revoke/', views.revoke_share, name='revoke_share'),
    path('sender/file/<uuid:file_id>/delete/', views.delete_file, name='delete_file'),

    # Receiver Portal & Shared Links
    path('receiver/dashboard/', views.receiver_dashboard, name='receiver_dashboard'),
    path('receiver/activity-logs/', views.receiver_activity_logs, name='receiver_activity_logs'),
    path('share/<str:token>/', views.access_shared_file, name='access_shared_file'),
    path('share/<str:token>/download/', views.download_file, name='download_file'),
    path('share/<str:token>/report/', views.report_file, name='report_file'),

    # Admin Portal
    path('admin-portal/dashboard/', views.admin_dashboard, name='admin_dashboard'),
    path('admin-portal/users/', views.admin_users, name='admin_users'),
    path('admin-portal/users/<int:user_id>/toggle-status/', views.admin_toggle_user_status, name='admin_toggle_user_status'),
    path('admin-portal/files/', views.admin_files, name='admin_files'),
    path('admin-portal/files/<uuid:file_id>/toggle-block/', views.admin_toggle_file_block, name='admin_toggle_file_block'),
    path('admin-portal/files/<uuid:file_id>/delete/', views.admin_delete_file, name='admin_delete_file'),
    path('admin-portal/reports/', views.admin_reports, name='admin_reports'),
    path('admin-portal/reports/<int:report_id>/resolve/', views.admin_resolve_report, name='admin_resolve_report'),
    path('admin-portal/audit-logs/', views.admin_audit_logs, name='admin_audit_logs'),
]
