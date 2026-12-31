
from unittest.mock import MagicMock

import pytest
from django.conf import settings
from django.core import mail
from django.core.cache import cache
from django.urls import reverse

from sbomify.apps.billing.tasks import send_enterprise_inquiry_email
from sbomify.apps.billing.tests.fixtures import *


@pytest.mark.django_db
class TestEnterpriseContactTurnstile:
    def test_select_plan_redirects_to_contact(self, client, sample_user, team_with_business_plan, enterprise_plan):
        """Test that selecting enterprise plan redirects to the contact view."""
        client.force_login(sample_user)
        
        response = client.post(
            reverse("billing:select_plan", kwargs={"workspace_key": team_with_business_plan.key}),
            {"plan": "enterprise"}
        )
        
        assert response.status_code == 302
        assert response.url == reverse("billing:enterprise_contact")

    def test_authenticated_contact_renders_turnstile(self, client, sample_user):
        """Test that the authenticated enterprise contact view renders the Turnstile widget."""
        client.force_login(sample_user)

        with pytest.MonkeyPatch.context() as m:
            m.setattr(settings, "TURNSTILE_SITE_KEY", "test-site-key")
            m.setattr(settings, "TURNSTILE_SECRET_KEY", "test-secret-key")

            response = client.get(reverse("billing:enterprise_contact"))

            assert response.status_code == 200
            # Check if the widget div is present
            assert 'class="cf-turnstile"' in response.content.decode()

    def test_authenticated_submission_requires_turnstile(self, client, sample_user):
        """
        Test that the authenticated form REJECTS submission WITHOUT a valid Turnstile token.
        """
        client.force_login(sample_user)
        
        form_data = {
            "company_name": "Test Co",
            "first_name": "John",
            "last_name": "Doe",
            "email": "john@example.com",
            "company_size": "startup",
            "primary_use_case": "compliance",
            "message": "This is a test message that is long enough.",
            # No cf_turnstile_response provided
        }
        
        with pytest.MonkeyPatch.context() as m:
            m.setattr(settings, "TURNSTILE_SITE_KEY", "test-site-key")
            m.setattr(settings, "TURNSTILE_SECRET_KEY", "test-secret-key")

            url = reverse("billing:enterprise_contact")
            
            # We need to mock the async task so we don't actually try to send email/dramatiq
            with pytest.MonkeyPatch.context() as mp:
                mock_task = MagicMock()
                mp.setattr("sbomify.apps.billing.views.send_enterprise_inquiry_email", mock_task)
                
                response = client.post(url, form_data)
                
                # If validation is enforced, it should render the page again (status 200) with errors
                assert response.status_code == 200
                assert "Please complete the security verification" in response.content.decode() or "This field is required" in response.content.decode()
                
                # And the task should NOT have been called
                assert not mock_task.send.called

    def test_public_submission_redirects_to_homepage(self, client):
        """
        Test that successful public submission redirects to sbomify.com.
        """
        form_data = {
            "company_name": "Test Co",
            "first_name": "John",
            "last_name": "Doe",
            "email": "john@example.com",
            "company_size": "startup",
            "primary_use_case": "compliance",
            "message": "This is a test message that is long enough.",
            "cf_turnstile_response": "test-token",
        }
        
        with pytest.MonkeyPatch.context() as m:
            m.setattr(settings, "TURNSTILE_SITE_KEY", "test-site-key")
            m.setattr(settings, "TURNSTILE_SECRET_KEY", "")

            url = reverse("public_enterprise_contact")
    
            with pytest.MonkeyPatch.context() as mp:
                mock_task = MagicMock()
                mp.setattr("sbomify.apps.billing.views.send_enterprise_inquiry_email", mock_task)
    
                response = client.post(url, form_data)
                
                # If form validation fails, status code will be 200.
                if response.status_code == 200:
                    print(response.context["form"].errors)
    
                assert response.status_code == 302
                expected_url = getattr(settings, "WEBSITE_BASE_URL", None) or "/"
                assert response.url == expected_url
                
                # Task should be called
                assert mock_task.send.called


def _inquiry(**fields):
    return {
        "company_name": "Acme",
        "company_size_display": "50-100",
        "industry": "Tech",
        "first_name": "Jane",
        "last_name": "Doe",
        "email": "jane@acme.example",
        "primary_use_case_display": "Compliance",
        "message": "We need enterprise.",
        "newsletter_signup": False,
        **fields,
    }


@pytest.fixture(autouse=True)
def _no_earlier_confirmation():
    cache.clear()


@pytest.mark.parametrize("is_public", [True, False])
def test_the_confirmation_holds_nothing_the_visitor_typed(is_public):
    """It goes to whatever address was entered, so the text must be ours alone."""
    typed = {
        "first_name": "Typedfirst",
        "last_name": "Typedlast",
        "company_name": "Typedcompany",
        "message": "Typedmessage",
        "email": "someone@example.com",
    }

    send_enterprise_inquiry_email(_inquiry(**typed), is_public=is_public)

    to_sales, confirmation = mail.outbox
    assert "Typedfirst" in to_sales.body
    assert confirmation.to == ["someone@example.com"]
    assert "Typed" not in confirmation.subject + confirmation.body


def test_an_address_gets_one_confirmation_a_day_and_sales_every_inquiry(settings):
    for email in ("jane@example.com", "Jane@Example.com", "sam@example.com"):
        send_enterprise_inquiry_email(_inquiry(email=email), is_public=True)

    sales = settings.ENTERPRISE_SALES_EMAIL
    assert [message.to for message in mail.outbox] == [
        [sales],
        ["jane@example.com"],
        [sales],
        [sales],
        ["sam@example.com"],
    ]


def test_a_line_break_in_the_company_name_does_not_lose_the_inquiry():
    send_enterprise_inquiry_email(_inquiry(company_name="Acme\r\nInc"))

    assert mail.outbox[0].subject == "Enterprise Inquiry from Acme Inc"


@pytest.mark.django_db
def test_enterprise_inquiry_replies_to_submitter(settings):
    """The sales-team notification must reply to the inquirer, not to ourselves,
    so a reply reaches the prospect instead of the sales inbox."""
    mail.outbox = []

    send_enterprise_inquiry_email(_inquiry(), is_public=True)

    assert len(mail.outbox) == 2
    sales_notification, user_confirmation = mail.outbox[0], mail.outbox[1]

    # Notification to the sales team -> reply goes to the prospect.
    assert sales_notification.to == [settings.ENTERPRISE_SALES_EMAIL]
    assert sales_notification.reply_to == ["jane@acme.example"]

    # Confirmation to the prospect -> reply still reaches the sales team.
    assert user_confirmation.to == ["jane@acme.example"]
    assert user_confirmation.reply_to == [settings.ENTERPRISE_SALES_EMAIL]
