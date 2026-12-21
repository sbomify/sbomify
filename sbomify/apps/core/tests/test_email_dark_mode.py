"""Every email renders, and keeps its navy and the white text on it through Gmail's dark mode.

Gmail's iOS app inverts every colour in a message and leaves background images
alone. The layouts survive it with a one-colour gradient under the navy and two
blend layers under any text on that navy, all hung off the `u + .body` markup
only Gmail produces. Without them the header turns lavender around a navy logo
and a button's white label goes dark on its fill. The button also carries its
fill on a table cell and its colours inline, so a client that strips <style>
still draws it, and inverts fill and label together.

EMAILS renders every template under sbomify/apps with synthetic data, and a
template missing from it fails, so a new email is checked from the start.
"""

import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
from django.conf import settings
from django.template.loader import render_to_string

BASE_DIR = Path(settings.BASE_DIR)
APP_EMAILS = BASE_DIR / "sbomify" / "apps"
LAYOUTS = [
    APP_EMAILS / "core" / "templates" / "core" / "emails" / "base.html.j2",
    BASE_DIR / "keycloak" / "themes" / "sbomify" / "email" / "html" / "template.ftl",
]
PARTIALS = {"core/emails/base.html.j2", "core/emails/button.html.j2"}

BASE_URL = "https://app.example.com"
WHEN = datetime(2030, 1, 15, 9, 30, tzinfo=timezone.utc)
TEAM = {"name": "Example Workspace", "key": "exampleKey01"}
MEMBER = {"first_name": "Ada", "username": "ada", "email": "ada@example.com", "get_full_name": "Ada Example"}
INVITATION = {"token": "synthetic-token", "expires_at": WHEN, "role": "member"}
REPORT = {"workspace_name": "Example Workspace", "report_id": "report000001", "status": "Triaged"}
BILLING = {
    "user_name": "Ada Example",
    "team_name": "Example Workspace",
    "action_url": f"{BASE_URL}/billing/portal/exampleKey01/",
    "upgrade_url": f"{BASE_URL}/billing/select-plan/exampleKey01/",
}
ONBOARDING = {
    "user": MEMBER,
    "workspace_key": "exampleKey01",
    "unsubscribe_url": f"{BASE_URL}/onboarding/unsubscribe/synthetic/",
}

# Template name without its extension -> (context, label of the button it must show, or None).
EMAILS: dict[str, tuple[dict[str, object], str | None]] = {
    "access_tokens/emails/token_expiry_email": (
        {"token": {"description": "CI upload"}, "team": TEAM, "expires_on": WHEN, "days_left": 3},
        None,
    ),
    "billing/emails/payment_failed": (BILLING, "Update payment information"),
    "billing/emails/payment_past_due": (BILLING, "Update payment information"),
    "billing/emails/payment_succeeded": (BILLING, None),
    "billing/emails/subscription_cancelled": (BILLING, "Reactivate subscription"),
    "billing/emails/subscription_ended": (BILLING, "Renew subscription"),
    "billing/emails/releases_archived": (
        {
            **BILLING,
            "base_url": BASE_URL,
            "limit": 10,
            "releases": [{"name": "Example Product 1.0", "path": "/product/p/release/r/"}],
        },
        "View plans",
    ),
    "billing/emails/test_template": ({"test_key": "synthetic"}, None),
    "billing/emails/trial_ending": ({**BILLING, "days_remaining": 3}, "Upgrade now"),
    "billing/emails/trial_expired": (BILLING, "Upgrade now"),
    "compliance/emails/cra_report_reminder": (
        {
            "stage_label": "Early warning",
            "overdue": False,
            "due": WHEN,
            "report": {"id": "report000001", "team": TEAM, "product": {"name": "Example Product"}},
        },
        None,
    ),
    "security_reports/emails/confirm": (
        {"workspace_name": "Example Workspace", "link": f"{BASE_URL}/public/workspace/w/report/confirm/t/"},
        "Confirm the report",
    ),
    "security_reports/emails/link": (
        {"workspace_name": "Example Workspace", "link": f"{BASE_URL}/public/workspace/w/report/r/t/"},
        "Follow your report",
    ),
    "security_reports/emails/new_report": (
        {**REPORT, "link": f"{BASE_URL}/workspaces/exampleKey01/bug-bounty/report000001/"},
        "Open the report",
    ),
    "security_reports/emails/assigned": (
        {**REPORT, "link": f"{BASE_URL}/workspaces/exampleKey01/bug-bounty/report000001/"},
        "Open the report",
    ),
    "security_reports/emails/status_changed": (
        {**REPORT, "replied": False, "link": f"{BASE_URL}/workspaces/exampleKey01/bug-bounty/report000001/"},
        "Open the report",
    ),
    "security_reports/emails/researcher_update": (
        {**REPORT, "replied": True, "link": f"{BASE_URL}/public/workspace/w/report/r/t/"},
        "Follow your report",
    ),
    "security_reports/emails/digest": (
        {
            "workspace_name": "Example Workspace",
            "waiting": 2,
            "proposed": 1,
            "quiet": 0,
            "assigned": 1,
            "link": f"{BASE_URL}/workspaces/exampleKey01/bug-bounty/",
        },
        "Open the queue",
    ),
    "security_reports/emails/cap_reached": (
        {"workspace_name": "Example Workspace", "link": f"{BASE_URL}/workspaces/exampleKey01/settings/trust-center"},
        "Open the settings",
    ),
    "documents/emails/access_approved": (
        {"user": MEMBER, "team": TEAM, "login_link": f"{BASE_URL}/login"},
        "View Trust Center",
    ),
    "documents/emails/access_rejected": ({"user": MEMBER, "team": TEAM}, None),
    "documents/emails/access_request_notification": (
        {
            "admin_user": MEMBER,
            "team": TEAM,
            "requester_name": "Jane Doe",
            "requester_email": "jane@example.com",
            "requires_nda": True,
            "nda_signed": True,
            "review_link": f"{BASE_URL}/documents/workspace/exampleKey01/access-requests",
        },
        "Review request",
    ),
    "documents/emails/access_revoked": ({"user": MEMBER, "team": TEAM}, None),
    "onboarding/emails/collaboration": (ONBOARDING, "Invite members"),
    "onboarding/emails/first_component": (ONBOARDING, "Create your first component"),
    "onboarding/emails/first_sbom": (ONBOARDING, "Upload your first SBOM"),
    "onboarding/emails/quick_start": (ONBOARDING, "Go to dashboard"),
    "onboarding/emails/welcome": (
        {**ONBOARDING, "is_trial": True, "trial_end_date": WHEN, "TRIAL_PERIOD_DAYS": 14},
        "Go to dashboard",
    ),
    "teams/emails/team_invite_email": ({"user": MEMBER, "team": TEAM, "invitation": INVITATION}, "Accept invitation"),
    "teams/emails/trust_center_invite_email": (
        {"user": MEMBER, "team": TEAM, "invitation": INVITATION},
        "Accept invitation",
    ),
}

BLENDED = '<span class="gmail-blend-screen"><span class="gmail-blend-difference">{}</span></span>'
BUTTON = re.compile(
    r'<td align="center" bgcolor="#25293f" class="button-cell" style="background-color: #25293f;[^"]*">\s*'
    r'<a href="(?P<href>[^"]*)" class="button" style="[^"]*\bcolor: #ffffff;[^"]*">'
    + BLENDED.format("(?P<label>[^<]*)")
)
RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")
COMMENT = re.compile(r"/\*.*?\*/|<#--.*?-->|\{% comment %\}.*?\{% endcomment %\}", re.S)


def _on_disk(suffix: str) -> set[str]:
    found = {
        str(path.relative_to(path.parents[2]))[: -len(suffix)]
        for path in APP_EMAILS.glob(f"*/templates/*/emails/*{suffix}")
    }
    return found - {name.removesuffix(".html.j2") for name in PARTIALS}


def _render(name: str, suffix: str) -> str:
    context, _ = EMAILS[name]
    return render_to_string(f"{name}{suffix}", {"base_url": BASE_URL, **context})


def _rules(source: str) -> dict[str, str]:
    style = re.search(r"<style>(.*?)</style>", source, re.S)
    assert style, "the layout has no <style> block"
    rules: dict[str, str] = {}
    for selectors, body in RULE.findall(COMMENT.sub("", style[1])):
        for selector in selectors.split(","):
            key = " ".join(selector.split())
            rules[key] = rules.get(key, "") + " ".join(body.split())
    return rules


def _layout(path: Path) -> str:
    if not path.exists():
        pytest.skip(f"{path.relative_to(BASE_DIR)} is not in this checkout")
    return path.read_text()


def test_every_email_template_is_rendered_here() -> None:
    templates = _on_disk(".html.j2") | _on_disk(".txt")
    assert templates - EMAILS.keys() == set(), "add these to EMAILS so they are rendered and checked"
    assert EMAILS.keys() - templates == set(), "these EMAILS entries name no template"


@pytest.mark.parametrize("name", sorted(_on_disk(".html.j2")))
def test_every_html_email_keeps_the_shared_header_and_button(name: str) -> None:
    html = _render(name, ".html.j2")
    label = EMAILS[name][1]

    assert '<body class="body">' in html, "u + .body needs the class on <body>"
    assert 'class="logo-cell"' in html and 'class="tagline-cell"' in html
    assert BLENDED.format("The Security Artifact Hub") in html

    buttons = BUTTON.findall(html)
    assert html.count('class="button"') == len(buttons), "a button is not core/emails/button.html.j2"
    if label is None:
        assert buttons == []
    else:
        assert [b_label for _, b_label in buttons] == [label]
        href = buttons[0][0]
        assert href.startswith("https://") and len(href) > len(BASE_URL), f"the button links nowhere: {href!r}"


@pytest.mark.parametrize("name", sorted(_on_disk(".txt")))
def test_every_text_email_renders(name: str) -> None:
    text = _render(name, ".txt")

    assert text.strip()
    assert "{{" not in text and "{%" not in text
    assert "<" not in text, "a plain-text email carries markup"


@pytest.mark.parametrize("path", LAYOUTS, ids=lambda p: p.name)
def test_gmail_keeps_the_navy_and_the_text_on_it(path: Path) -> None:
    source = _layout(path)
    rules = _rules(source)

    assert '<body class="body">' in source, "u + .body needs the class on <body>"
    for selector in ("u + .body .logo-cell", "u + .body .tagline-cell", "u + .body .button-cell"):
        assert "background-image: linear-gradient(#25293f, #25293f)" in rules.get(selector, ""), selector
    assert "mix-blend-mode: screen" in rules.get("u + .body .gmail-blend-screen", "")
    assert "mix-blend-mode: difference" in rules.get("u + .body .gmail-blend-difference", "")
    assert BLENDED.format("The Security Artifact Hub") in source


def test_the_keycloak_button_is_the_app_button() -> None:
    source = _layout(LAYOUTS[1])
    macro = re.search(r"<#macro button href>(.*?)</#macro>", source, re.S)
    assert macro, "template.ftl has no button macro"

    assert BUTTON.search(macro[1].replace("${href}", BASE_URL).replace("<#nested>", "Reset password"))
    for name in ("email-verification", "executeActions", "password-reset"):
        assert "<@layout.button href=link>" in (LAYOUTS[1].parent / f"{name}.ftl").read_text(), name


def test_no_email_writes_a_bare_button() -> None:
    templates = [
        *APP_EMAILS.glob("*/templates/*/emails/*.html.j2"),
        *BASE_DIR.glob("keycloak/themes/sbomify/email/html/*.ftl"),
    ]
    bare = [
        str(path.relative_to(BASE_DIR))
        for path in templates
        if path.name not in {"button.html.j2", "template.ftl"} and 'class="button' in path.read_text()
    ]
    assert not bare, f"write these through core/emails/button.html.j2 or the layout's button macro: {bare}"
