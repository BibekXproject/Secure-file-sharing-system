"""
Django forms for authentication, file encryption upload, sharing, reporting, and 2FA.
"""

from django import forms
from django.contrib.auth.forms import AuthenticationForm, PasswordChangeForm
from django.contrib.auth.models import User

from .models import FileReport, FileShare, UserProfile


class RegisterForm(forms.ModelForm):
    """Account registration form shared by Sender and Receiver portals."""

    password = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-input', 'placeholder': 'Enter password (min 8 chars)'})
    )
    confirm_password = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-input', 'placeholder': 'Confirm password'})
    )
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={'class': 'form-input', 'placeholder': 'name@organization.com'})
    )

    class Meta:
        model = User
        fields = ['username', 'email']
        widgets = {
            'username': forms.TextInput(attrs={'class': 'form-input', 'placeholder': 'Enter unique username'}),
        }

    def clean(self):
        cleaned_data = super().clean()
        password = cleaned_data.get('password')
        confirm_password = cleaned_data.get('confirm_password')
        if password and confirm_password and password != confirm_password:
            self.add_error('confirm_password', 'Passwords do not match.')
        if password and len(password) < 8:
            self.add_error('password', 'Password must be at least 8 characters long.')
        return cleaned_data


class RoleLoginForm(AuthenticationForm):
    """Styled login form used by Sender, Receiver, and Admin portals."""

    username = forms.CharField(
        widget=forms.TextInput(attrs={'class': 'form-input', 'placeholder': 'Username'})
    )
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-input', 'placeholder': 'Password'})
    )


class StyledPasswordChangeForm(PasswordChangeForm):
    """Django PasswordChangeForm styled with the project's form-input class."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs['class'] = 'form-input'


class FileUploadForm(forms.Form):
    """Upload form capturing the file payload plus initial share settings."""

    file = forms.FileField(
        widget=forms.FileInput(attrs={'class': 'file-input-field', 'id': 'file-upload-input'}),
        help_text="Select any file to encrypt using AES-256-GCM.",
    )
    expiry_hours = forms.IntegerField(
        initial=24,
        required=False,
        min_value=1,
        max_value=720,
        widget=forms.NumberInput(attrs={'class': 'form-input', 'placeholder': '24'}),
        help_text="File validity duration (Default: 24 hours / 1 day).",
    )
    share_with_receiver = forms.ModelChoiceField(
        queryset=User.objects.filter(profile__role=UserProfile.ROLE_RECEIVER),
        required=False,
        empty_label="Generate Link Only (No Direct Account)",
        widget=forms.Select(attrs={'class': 'form-input'}),
        help_text="Optionally assign directly to a registered Receiver.",
    )
    receiver_email = forms.EmailField(
        required=False,
        widget=forms.EmailInput(attrs={'class': 'form-input', 'placeholder': 'recipient@example.com'}),
        help_text="Optional target email address.",
    )
    permission = forms.ChoiceField(
        choices=FileShare.PERMISSION_CHOICES,
        initial=FileShare.PERMISSION_DOWNLOAD,
        widget=forms.Select(attrs={'class': 'form-input'}),
        help_text="Access rights granted to the receiver.",
    )
    access_password = forms.CharField(
        required=False,
        widget=forms.PasswordInput(attrs={'class': 'form-input', 'placeholder': 'Optional link passkey'}),
        help_text="Optional passkey required before decryption.",
    )
    max_downloads = forms.IntegerField(
        initial=0,
        required=False,
        min_value=0,
        widget=forms.NumberInput(attrs={'class': 'form-input', 'placeholder': '0'}),
        help_text="Maximum allowed downloads (0 for unlimited until expiry).",
    )


class CreateShareLinkForm(forms.Form):
    """Form for generating an additional share link on an existing encrypted file."""

    receiver = forms.ModelChoiceField(
        queryset=User.objects.filter(profile__role=UserProfile.ROLE_RECEIVER),
        required=False,
        empty_label="Open Secure Link",
        widget=forms.Select(attrs={'class': 'form-input'}),
    )
    receiver_email = forms.EmailField(
        required=False,
        widget=forms.EmailInput(attrs={'class': 'form-input', 'placeholder': 'recipient@example.com'}),
    )
    permission = forms.ChoiceField(
        choices=FileShare.PERMISSION_CHOICES,
        initial=FileShare.PERMISSION_DOWNLOAD,
        widget=forms.Select(attrs={'class': 'form-input'}),
    )
    expiry_hours = forms.IntegerField(
        initial=24,
        required=False,
        min_value=1,
        max_value=720,
        widget=forms.NumberInput(attrs={'class': 'form-input'}),
    )
    access_password = forms.CharField(
        required=False,
        widget=forms.PasswordInput(attrs={'class': 'form-input', 'placeholder': 'Optional link passkey'}),
    )
    max_downloads = forms.IntegerField(
        initial=0,
        required=False,
        min_value=0,
        widget=forms.NumberInput(attrs={'class': 'form-input'}),
    )


class FileReportForm(forms.ModelForm):
    """Form allowing receivers to report suspicious or policy-violating files."""

    class Meta:
        model = FileReport
        fields = ['reason', 'details']
        widgets = {
            'reason': forms.Select(attrs={'class': 'form-input'}),
            'details': forms.Textarea(attrs={
                'class': 'form-input',
                'rows': 4,
                'placeholder': 'Provide specific details regarding this security concern.',
            }),
        }


class ProfileUpdateForm(forms.ModelForm):
    """Basic profile details update form."""

    class Meta:
        model = User
        fields = ['first_name', 'last_name', 'email']
        widgets = {
            'first_name': forms.TextInput(attrs={'class': 'form-input'}),
            'last_name': forms.TextInput(attrs={'class': 'form-input'}),
            'email': forms.EmailInput(attrs={'class': 'form-input'}),
        }


class TOTPVerificationForm(forms.Form):
    """6-digit Google Authenticator TOTP code entry form."""

    code = forms.CharField(
        max_length=6,
        min_length=6,
        widget=forms.TextInput(attrs={
            'class': 'form-input totp-input mono',
            'placeholder': '000000',
            'autocomplete': 'one-time-code',
            'pattern': '[0-9]{6}',
            'autofocus': 'autofocus',
        }),
    )
