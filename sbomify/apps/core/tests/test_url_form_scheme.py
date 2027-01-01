"""A web address typed without a scheme is read as https."""

from types import SimpleNamespace

from django import forms
from django.contrib import admin
from django.contrib.auth import get_user_model

from sbomify.apps.teams.forms import OnboardingCompanyForm


def test_onboarding_website():
    form = OnboardingCompanyForm({"company_name": "Acme", "contact_name": "Jane", "website": "acme.com"})

    assert form.is_valid(), form.errors
    assert form.cleaned_data["website"] == "https://acme.com"


def test_admin_forms():
    request = SimpleNamespace(user=get_user_model()(is_active=True, is_superuser=True))
    schemes = {
        field.assume_scheme
        for model_admin in admin.site._registry.values()
        for field in model_admin.get_form(request).base_fields.values()
        if isinstance(field, forms.URLField)
    }

    assert schemes == {"https"}
