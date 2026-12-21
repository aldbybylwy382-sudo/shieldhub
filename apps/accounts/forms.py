"""
ShieldHub — Accounts Forms
"""
from django import forms
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.utils.translation import gettext_lazy as _
from .models import User


class LoginForm(AuthenticationForm):
    username = forms.EmailField(
        label=_('البريد الإلكتروني'),
        widget=forms.EmailInput(attrs={
            'class': 'form-control',
            'placeholder': 'example@company.com',
            'autofocus': True,
        })
    )
    password = forms.CharField(
        label=_('كلمة المرور'),
        strip=False,
        widget=forms.PasswordInput(attrs={
            'class': 'form-control',
            'placeholder': '••••••••',
        })
    )


class RegisterForm(forms.ModelForm):
    org_name = forms.CharField(
        max_length=200,
        label=_('اسم المنشأة'),
        widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': _('شركة المثال المحدودة')})
    )
    industry = forms.ChoiceField(
        choices=[('', _('اختر القطاع...'))] + [
            ('finance', _('المال والمصارف')),
            ('healthcare', _('الرعاية الصحية')),
            ('technology', _('التقنية')),
            ('retail', _('التجزئة والتجارة الإلكترونية')),
            ('government', _('الجهات الحكومية')),
            ('education', _('التعليم')),
            ('other', _('أخرى')),
        ],
        label=_('القطاع'),
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    password1 = forms.CharField(
        label=_('كلمة المرور'),
        min_length=10,
        widget=forms.PasswordInput(attrs={'class': 'form-control', 'placeholder': '(10 أحرف على الأقل)'})
    )
    password2 = forms.CharField(
        label=_('تأكيد كلمة المرور'),
        widget=forms.PasswordInput(attrs={'class': 'form-control', 'placeholder': '••••••••••'})
    )

    class Meta:
        model = User
        fields = ['email', 'first_name', 'last_name']
        widgets = {
            'email': forms.EmailInput(attrs={'class': 'form-control', 'placeholder': 'name@company.com'}),
            'first_name': forms.TextInput(attrs={'class': 'form-control', 'placeholder': _('الاسم الأول')}),
            'last_name': forms.TextInput(attrs={'class': 'form-control', 'placeholder': _('اسم العائلة')}),
        }

    def clean_email(self):
        email = self.cleaned_data['email'].lower()
        if User.objects.filter(email=email).exists():
            raise forms.ValidationError(_('هذا البريد الإلكتروني مسجل مسبقاً'))
        return email

    def clean(self):
        cleaned = super().clean()
        p1 = cleaned.get('password1')
        p2 = cleaned.get('password2')
        if p1 and p2 and p1 != p2:
            raise forms.ValidationError(_('كلمتا المرور غير متطابقتين'))
        return cleaned

    def save(self, commit=True):
        user = super().save(commit=False)
        user.set_password(self.cleaned_data['password1'])
        if commit:
            user.save()
        return user


class ProfileForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ['first_name', 'last_name', 'phone', 'preferred_language', 'avatar']
        widgets = {
            'first_name': forms.TextInput(attrs={'class': 'form-control'}),
            'last_name': forms.TextInput(attrs={'class': 'form-control'}),
            'phone': forms.TextInput(attrs={'class': 'form-control'}),
            'preferred_language': forms.Select(attrs={'class': 'form-control'}),
        }
