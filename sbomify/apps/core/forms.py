from __future__ import annotations

import json
from datetime import timedelta
from typing import Any, cast

import requests
from django import forms
from django.conf import settings

from sbomify.apps.core.integrations.http import post_form


class CreateAccessTokenForm(forms.Form):
    # Default token lifetime. Tokens used to live forever (security issue
    # #215); new tokens expire after 90 days unless the user explicitly
    # opts out via the "No expiration" choice.
    DEFAULT_EXPIRY_DAYS = 90
    # Presets are stored in hours because the short end of the range is where
    # they matter: a token minted for one CI run wants 12 or 24 hours, and
    # expressing that in days would round it away.
    HOUR = 1
    DAY = 24
    CUSTOM_CHOICE = "custom"
    NEVER_CHOICE = "never"
    EXPIRY_CHOICES = [
        (str(1 * HOUR), "1 hour"),
        (str(12 * HOUR), "12 hours"),
        (str(24 * HOUR), "24 hours"),
        (str(7 * DAY), "7 days"),
        (str(30 * DAY), "30 days"),
        (str(60 * DAY), "60 days"),
        (str(90 * DAY), "90 days"),
        (str(365 * DAY), "1 year"),
        (CUSTOM_CHOICE, "Custom…"),
        (NEVER_CHOICE, "No expiration"),
    ]

    CUSTOM_UNITS = [("hours", "hours"), ("days", "days")]
    # A year of hours. Past this the row is indistinguishable from "never" in
    # practice, and an unbounded value would overflow the date arithmetic.
    MAX_CUSTOM_HOURS = 365 * DAY

    description = forms.CharField(
        max_length=255,
        error_messages={"required": "Please provide a name for the token."},
    )
    expires_in_hours = forms.ChoiceField(
        choices=EXPIRY_CHOICES,
        required=False,
        initial=str(DEFAULT_EXPIRY_DAYS * DAY),
        label="Expiration",
        widget=forms.Select(attrs={"class": "tw-form-select", "x-model": "expiryChoice"}),
    )
    custom_expiry_value = forms.IntegerField(
        required=False,
        min_value=1,
        label="Custom expiry",
        widget=forms.NumberInput(attrs={"class": "tw-form-input", "placeholder": "e.g. 8"}),
    )
    custom_expiry_unit = forms.ChoiceField(
        choices=CUSTOM_UNITS,
        required=False,
        initial="hours",
        label="Unit",
        widget=forms.Select(attrs={"class": "tw-form-select"}),
    )

    def clean(self) -> dict[str, Any]:
        cleaned = super().clean() or {}
        if cleaned.get("expires_in_hours") != self.CUSTOM_CHOICE:
            return cleaned

        value = cleaned.get("custom_expiry_value")
        if value is None:
            # Only when the field is genuinely empty. A value the field itself
            # rejected — a 0, a negative, something non-numeric — is also absent
            # from cleaned_data, and adding "enter how long" underneath the
            # field's own message tells the user to do what they just did.
            if "custom_expiry_value" not in self.errors:
                self.add_error("custom_expiry_value", "Enter how long the token should last.")
            return cleaned
        hours = value * (self.DAY if cleaned.get("custom_expiry_unit") == "days" else self.HOUR)
        if hours > self.MAX_CUSTOM_HOURS:
            self.add_error(
                "custom_expiry_value",
                'A custom expiry cannot exceed one year — choose "No expiration" if that is what you mean.',
            )
        return cleaned

    # Action scope (#215). "full" = unscoped (legacy default); the others narrow
    # what the token may do regardless of the user's role. Maps to a concrete
    # scope list via authz.SCOPE_PRESETS so the choices can't drift from the
    # action vocabulary can() enforces.
    SCOPE_CHOICES = [
        ("full", "Full access"),
        ("publish", "Publish only (CI/CD upload)"),
        ("agent", "AI agent"),
        ("read_only", "Read-only"),
    ]
    scope = forms.ChoiceField(
        choices=SCOPE_CHOICES,
        required=False,
        initial="full",
        label="Access scope",
        widget=forms.Select(attrs={"class": "tw-form-select"}),
    )

    def scopes(self) -> list[str] | None:
        """Chosen action scopes, or ``None`` for an unscoped (full) token.

        Only valid after ``is_valid()``.
        """
        from sbomify.apps.core.authz import SCOPE_PRESETS

        # Direct index (not .get) so a SCOPE_CHOICES/SCOPE_PRESETS drift raises
        # KeyError instead of silently falling through to a full token. The
        # choice is validated against SCOPE_CHOICES (a subset of the preset keys),
        # and a blank choice (required=False) falls back to "full".
        preset = SCOPE_PRESETS[self.cleaned_data.get("scope") or "full"]
        # Copy the preset list so a caller mutating token.scopes in place can't
        # corrupt the shared SCOPE_PRESETS value (None stays None — full token).
        return list(preset) if preset is not None else None

    def expiry_delta(self) -> timedelta | None:
        """Chosen token lifetime, or ``None`` for no expiration.

        An omitted or blank choice falls back to the secure default (90 days);
        the explicit ``"never"`` sentinel maps to ``None``. Only valid after
        ``is_valid()``.
        """
        choice = self.cleaned_data.get("expires_in_hours") or str(self.DEFAULT_EXPIRY_DAYS * self.DAY)
        if choice == self.NEVER_CHOICE:
            return None
        if choice == self.CUSTOM_CHOICE:
            value = self.cleaned_data.get("custom_expiry_value") or 0
            unit = self.DAY if self.cleaned_data.get("custom_expiry_unit") == "days" else self.HOUR
            return timedelta(hours=value * unit)
        return timedelta(hours=int(choice))


class TogglePublicStatusForm(forms.Form):
    is_public = forms.BooleanField(required=False)


class ProductCreateForm(forms.Form):
    name = forms.CharField(max_length=255)
    description = forms.CharField(max_length=1000, required=False)


class ComponentCreateForm(forms.Form):
    name = forms.CharField(max_length=255)
    component_type = forms.ChoiceField(
        choices=[("bom", "xBOM"), ("document", "Document")], initial="bom", required=False
    )
    is_global = forms.BooleanField(required=False)

    def clean_component_type(self) -> str:
        return self.cleaned_data["component_type"] or "bom"


class ReleaseCreateForm(forms.Form):
    product_id = forms.ChoiceField(label="Product")
    name = forms.CharField(max_length=255, label="Release name")
    version = forms.CharField(max_length=255, required=False)
    description = forms.CharField(max_length=1000, required=False)
    is_prerelease = forms.BooleanField(required=False)
    created_at = forms.DateTimeField(required=False)
    released_at = forms.DateTimeField(required=False)
    replaces = forms.ChoiceField(required=False)
    replaces_line = forms.ChoiceField(choices=[("same", "Same line"), ("new", "New line")], required=False)
    dropped_replaces = False

    def __init__(
        self,
        *args: Any,
        products: list[tuple[str, str]],
        candidates: list[tuple[str, str]] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        cast(forms.ChoiceField, self.fields["product_id"]).choices = [("", "Choose a product"), *products]
        cast(forms.ChoiceField, self.fields["replaces"]).choices = [("", "None"), *(candidates or [])]

    def clean(self) -> dict[str, Any]:
        cleaned = super().clean() or {}
        # The prerelease box clears Replaces in the browser; a submit that beats the page script keeps the
        # server's preselection, which never has a line. A line means the user chose the predecessor.
        if cleaned.get("is_prerelease") and not cleaned.get("replaces_line"):
            # The view says so: someone who did pick it would otherwise take the link as made.
            self.dropped_replaces = bool(cleaned.get("replaces"))
            cleaned["replaces"] = ""
        # Same line retires the release it replaces, so the form never guesses which one is meant.
        if cleaned.get("replaces") and not cleaned.get("replaces_line"):
            self.add_error("replaces_line", "Choose Same line or New line, or set Release it replaces to None.")
        return cleaned


class SupportContactForm(forms.Form):
    """Form for general support contact inquiries."""

    # Contact Information
    first_name = forms.CharField(
        max_length=100,
        required=True,
        widget=forms.TextInput(attrs={"class": "form-control", "placeholder": "Your first name"}),
        label="First Name",
    )

    last_name = forms.CharField(
        max_length=100,
        required=True,
        widget=forms.TextInput(attrs={"class": "form-control", "placeholder": "Your last name"}),
        label="Last Name",
    )

    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={"class": "form-control", "placeholder": "your.email@example.com"}),
        label="Email Address",
    )

    # Support Request Details
    SUPPORT_TYPE_CHOICES = [
        ("", "Select support type"),
        ("bug", "Bug Report"),
        ("feature", "Feature Request"),
        ("account", "Account Issue"),
        ("billing", "Billing Question"),
        ("technical", "Technical Support"),
        ("general", "General Question"),
        ("other", "Other"),
    ]

    support_type = forms.ChoiceField(
        choices=SUPPORT_TYPE_CHOICES,
        required=True,
        widget=forms.Select(attrs={"class": "form-select"}),
        label="Type of Support Request",
    )

    subject = forms.CharField(
        max_length=200,
        required=True,
        widget=forms.TextInput(attrs={"class": "form-control", "placeholder": "Brief description of your issue"}),
        label="Subject",
    )

    message = forms.CharField(
        required=True,
        widget=forms.Textarea(
            attrs={
                "class": "form-control",
                "rows": 6,
                "placeholder": (
                    "Please describe your issue or question in detail. "
                    "Include any relevant information that might help us assist you better."
                ),
            }
        ),
        label="Message",
    )

    # System Information (optional, to help with troubleshooting)
    browser_info = forms.CharField(
        max_length=500,
        required=False,
        widget=forms.TextInput(attrs={"class": "form-control", "placeholder": "e.g., Chrome 120, Safari 17, etc."}),
        label="Browser/Version (Optional)",
        help_text="Helpful for technical issues",
    )

    # Cloudflare Turnstile token
    cf_turnstile_response = forms.CharField(
        widget=forms.HiddenInput(),
        required=False,  # Will be set to True in production
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # Make Turnstile token required unless in DEBUG mode
        if not settings.DEBUG:
            self.fields["cf_turnstile_response"].required = True

    def clean_message(self) -> str:
        """Validate message length and content."""
        message = self.cleaned_data.get("message", "")

        if len(message.strip()) < 10:
            raise forms.ValidationError("Please provide a more detailed message (at least 10 characters).")

        return message.strip()  # type: ignore[no-any-return]

    def clean_subject(self) -> str:
        """Clean and validate subject."""
        subject = self.cleaned_data.get("subject", "")
        return subject.strip()  # type: ignore[no-any-return]

    def clean_cf_turnstile_response(self) -> str:
        """Validate Cloudflare Turnstile response."""
        token = self.cleaned_data.get("cf_turnstile_response")

        # Skip Turnstile validation in development mode
        if settings.DEBUG:
            return token or "dev-mode-bypass"

        if not token:
            raise forms.ValidationError("Please complete the security verification.")

        # Verify token with Cloudflare
        try:
            response = post_form(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data={
                    "secret": settings.TURNSTILE_SECRET_KEY,
                    "response": token,
                },
            )
            result = response.json()

            if not result.get("success", False):
                raise forms.ValidationError("Security verification failed. Please try again.")

        except (requests.RequestException, json.JSONDecodeError):
            raise forms.ValidationError("Unable to verify security check. Please try again.")

        return token  # type: ignore[no-any-return]
