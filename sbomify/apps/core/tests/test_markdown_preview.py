"""The Markdown editor's preview: the server renders the draft the way readers will see it."""

from __future__ import annotations

import pytest
from django.urls import reverse

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

pytestmark = pytest.mark.django_db


@pytest.fixture
def signed_in(client, sample_team_with_owner_member):
    setup_authenticated_client_session(client, sample_team_with_owner_member.team, sample_team_with_owner_member.user)
    return client


def test_it_renders_the_named_field_as_markdown(signed_in):
    response = signed_in.post(
        reverse("core:markdown_preview"), {"field": "note", "note": "**Blocked** at the [WAF](https://example.com)."}
    )

    assert response.status_code == 200
    html = response.content.decode()
    assert "<strong>Blocked</strong>" in html
    assert 'href="https://example.com"' in html


def test_raw_html_is_shown_as_text(signed_in):
    response = signed_in.post(reverse("core:markdown_preview"), {"field": "note", "note": "<script>alert(1)</script>"})

    html = response.content.decode()
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_an_empty_draft_says_so(signed_in):
    response = signed_in.post(reverse("core:markdown_preview"), {"field": "note", "note": "   "})

    assert "Nothing to preview." in response.content.decode()


def test_it_needs_a_signed_in_user(client):
    response = client.post(reverse("core:markdown_preview"), {"field": "note", "note": "Hi"})

    assert response.status_code == 302


def test_oversize_preview_reports_the_limit_instead_of_truncating(signed_in):
    from sbomify.apps.core.markdown_limits import MAX_NOTE_LENGTH, NOTE_TOO_LONG

    response = signed_in.post(reverse("core:markdown_preview"), {"text": "a" * (MAX_NOTE_LENGTH + 1)})
    assert NOTE_TOO_LONG in response.content.decode()


@pytest.mark.parametrize("opener", ["[", "!["])
def test_unclosed_labels_remain_literal_at_the_preview_limit(signed_in, opener):
    from sbomify.apps.core.markdown_limits import MAX_NOTE_LENGTH

    draft = opener * (MAX_NOTE_LENGTH // len(opener))
    response = signed_in.post(reverse("core:markdown_preview"), {"text": draft})
    assert draft in response.content.decode()


def test_many_code_spans_and_trailing_punctuation_keep_their_content(signed_in):
    draft = "`word` " * 5000 + "https://example.org/a(b)" + ")" * 5000
    html = signed_in.post(reverse("core:markdown_preview"), {"text": draft}).content.decode()
    assert html.count("<code>word</code>") == 5000
    assert 'href="https://example.org/a(b)"' in html
    assert "</a>" + ")" * 5000 in html
