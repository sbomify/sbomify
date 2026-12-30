"""The researcher side of a bug bounty program: the switch, the form, and confirming by email.

A submission stays a :class:`PendingReport` until its researcher follows the
link emailed to them. Confirming files it through ``services.submit_report``,
so the team, the queue and the audit log never see an address nobody
confirmed.

Emails carry the workspace's name, a link and the report's state. Nothing the
researcher typed goes into one, subject included.
"""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
from datetime import timedelta
from typing import Any

from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.db import transaction
from django.db.models import QuerySet
from django.template.loader import render_to_string
from django.utils import timezone

from sbomify.apps.billing.billing_helpers import check_rate_limit
from sbomify.apps.core import captcha
from sbomify.apps.core.authz import can
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.url_utils import build_custom_domain_url, get_base_url
from sbomify.logging import getLogger

from . import notify, services
from .models import MAX_RETENTION_YEARS, BugBountyProgram, PendingReport, SecurityReport

logger = getLogger(__name__)

CONFIRM_FOR = timedelta(hours=24)
MAX_DETAILS = services.MAX_TEXT
MAX_DAILY_CAP = 1000
SUBMITS_PER_IP = 5
SUBMITS_PER_EMAIL = 3
# Across every workspace, so one mailbox cannot be flooded through many programs.
SUBMITS_PER_EMAIL_ANYWHERE = 10
# Unconfirmed submissions in any 24 hours. Separate from the daily cap, which
# counts confirmed reports only, so submissions nobody confirms cannot use it
# up. This bounds the confirmation mail the form sends.
MAX_PENDING_PER_DAY = 200
_HOUR = 3600
_DAY = timedelta(hours=24)


def program_live(workspace: Any) -> bool:
    """Whether the form takes reports. Everything that turned it on must still hold."""
    return _refusal(workspace) is None and BugBountyProgram.objects.filter(team=workspace, enabled=True).exists()


def set_program(
    request: Any, workspace: Any, *, enabled: bool, daily_cap: int, retention_years: int | None = None
) -> ServiceResult[BugBountyProgram]:
    """Switch the program on or off, and set its limits.

    Switching off always works; switching on needs everything in place.
    ``retention_years`` is how long a closed report is kept before it is
    deleted. Left out, the period stays as it is.
    """
    if not can(request, "security_report:configure", workspace):
        return ServiceResult.failure("Only owners and admins can change the bug bounty program.", 403)
    if not 1 <= daily_cap <= MAX_DAILY_CAP:
        return ServiceResult.failure(f"Set a daily cap from 1 to {MAX_DAILY_CAP}.", 400)
    if retention_years is not None and not 1 <= retention_years <= MAX_RETENTION_YEARS:
        return ServiceResult.failure(f"Keep closed reports for 1 to {MAX_RETENTION_YEARS} years.", 400)
    if enabled and (refusal := _refusal(workspace)) is not None:
        return ServiceResult.failure(*refusal)
    values: dict[str, Any] = {"enabled": enabled, "daily_cap": daily_cap}
    if retention_years is not None:
        values["retention_years"] = retention_years
    program, _ = BugBountyProgram.objects.update_or_create(team=workspace, defaults=values)
    return ServiceResult.success(program)


def program_settings(workspace: Any) -> dict[str, Any]:
    """What the settings tab shows: the switch, the cap, the form's address, and why it cannot go on."""
    program = BugBountyProgram.objects.filter(team=workspace).first()
    refusal = _refusal(workspace)
    return {
        "enabled": bool(program and program.enabled),
        "daily_cap": program.daily_cap if program else BugBountyProgram._meta.get_field("daily_cap").default,
        "max_daily_cap": MAX_DAILY_CAP,
        "retention_years": program.retention_years if program else services.RETENTION_YEARS,
        "max_retention_years": MAX_RETENTION_YEARS,
        "live": bool(program and program.enabled) and refusal is None,
        "form_url": form_url(workspace),
        "refusal": refusal[0] if refusal else "",
    }


def public_url(workspace: Any, path: str) -> str:
    """An absolute Trust Center address: the workspace's own domain if it has one."""
    return build_custom_domain_url(workspace, path) or f"{get_base_url()}/public/workspace/{workspace.key}{path}"


def address_bucket(ip: str) -> str:
    """What a per-address limit counts: the IPv4 address, or the IPv6 /64, which one client usually holds whole."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


def form_url(workspace: Any) -> str:
    return public_url(workspace, "/report/")


def start_submission(
    workspace: Any,
    *,
    title: str,
    details: str,
    email: str,
    captcha_token: str,
    remote_ip: str,
    credit: bool = False,
    credit_name: str = "",
) -> ServiceResult[None]:
    """Take a submission and email its researcher a link to confirm it.

    The researcher is credited by ``credit_name`` only when they ticked ``credit``.
    """
    if not program_live(workspace):
        return ServiceResult.failure("This workspace is not taking reports.", 404)
    title, email = title.strip(), email.strip().lower()
    credit_name = credit_name.strip() if credit else ""
    if credit and not credit_name:
        return ServiceResult.failure("Enter the name to credit, or untick the box.", 400)
    problem = services.check_report_fields(title=title, details=details, email=email, credit_name=credit_name)
    if problem is not None:
        return ServiceResult.failure(problem, 400)
    if len(details) > MAX_DETAILS:
        return ServiceResult.failure(f"Keep the details under {MAX_DETAILS:,} characters.", 400)
    too_many: ServiceResult[None] = ServiceResult.failure("Too many reports sent from here. Try again in an hour.", 429)
    if check_rate_limit(f"bounty_submit_ip:{address_bucket(remote_ip)}", SUBMITS_PER_IP, _HOUR):
        return too_many
    if not captcha.verify(captcha_token, remote_ip):
        return ServiceResult.failure("The security check failed. Try again.", 400)
    # Charged only after the CAPTCHA, so nobody can use up a researcher's
    # allowance without solving one, and per workspace, so it holds them back
    # nowhere else.
    mailbox = _digest(email)
    if check_rate_limit(f"bounty_submit_email:{workspace.pk}:{mailbox}", SUBMITS_PER_EMAIL, _HOUR) or check_rate_limit(
        f"bounty_submit_email:{mailbox}", SUBMITS_PER_EMAIL_ANYWHERE, _HOUR
    ):
        return too_many

    now = timezone.now()
    token = secrets.token_urlsafe(32)
    with transaction.atomic():
        # One lock per workspace, so two submissions at a limit cannot both pass it.
        program = BugBountyProgram.objects.select_for_update().get(team=workspace)
        day_is_full = _day_is_full(program)
        if day_is_full or (
            PendingReport.objects.filter(team=workspace, created_at__gte=now - _DAY).count() >= MAX_PENDING_PER_DAY
        ):
            return _full(workspace, flood=not day_is_full)
        PendingReport.objects.filter(team=workspace, expires_at__lte=now).delete()
        PendingReport.objects.create(
            team=workspace,
            email=email,
            title=title,
            details=details,
            credit_name=credit_name,
            token_hash=_digest(token),
            expires_at=now + CONFIRM_FOR,
        )
        link = public_url(workspace, f"/report/confirm/{token}/")
        transaction.on_commit(lambda: _mail(email, "confirm", workspace, link))
    return ServiceResult.success(None)


def confirmation_waiting(workspace: Any, token: str) -> bool:
    return _waiting(workspace, token).exists()


def confirm_submission(workspace: Any, token: str) -> ServiceResult[str]:
    """File a confirmed submission. Returns the report's private link token, the one time it exists in clear."""
    if not program_live(workspace):
        return _link_gone()
    with transaction.atomic():
        program = BugBountyProgram.objects.select_for_update().get(team=workspace)
        pending = _waiting(workspace, token).select_for_update().first()
        if pending is None:
            return _link_gone()
        if _day_is_full(program):
            # The link stays good until it expires, so it can be confirmed tomorrow.
            return _full(workspace)
        filed = services.submit_report(
            workspace,
            email=pending.email,
            title=pending.title,
            details=pending.details,
            credit_name=pending.credit_name,
        )
        if not filed.ok or filed.value is None:
            return ServiceResult.failure(filed.error or "The report could not be filed.", filed.status_code)
        email = pending.email
        pending.delete()
        private = filed.value[1]
        link = public_url(workspace, f"/report/r/{private}/")
        transaction.on_commit(lambda: _mail(email, "link", workspace, link))
    return ServiceResult.success(private)


def _day_is_full(program: BugBountyProgram) -> bool:
    """Whether the workspace has its day's confirmed reports."""
    since = timezone.now() - _DAY
    return SecurityReport.objects.filter(team_id=program.team_id, created_at__gte=since).count() >= program.daily_cap


def _full(workspace: Any, *, flood: bool = False) -> ServiceResult[Any]:
    """Turn the report away, and tell the workspace's admins the form is full. A failed alert never fails the form."""
    transaction.on_commit(lambda: notify.alert_cap_reached(workspace, flood=flood), robust=True)
    return ServiceResult.failure("This program is not taking more reports today. Try again tomorrow.", 429)


def link_belongs(workspace: Any, token: str) -> bool:
    """Whether a report's private link is this workspace's. Another's opens nothing here."""
    return SecurityReport.objects.filter(team=workspace, token_hash=_digest(token)).exists()


def _waiting(workspace: Any, token: str) -> QuerySet[PendingReport]:
    return PendingReport.objects.filter(team=workspace, token_hash=_digest(token), expires_at__gt=timezone.now())


def _refusal(workspace: Any) -> tuple[str, int] | None:
    """Why the program cannot be on, or ``None``."""
    if not services.bug_bounty_available(workspace):
        return "This workspace's plan does not include a bug bounty program.", 403
    if not captcha.configured():
        return "Set up a CAPTCHA for this install first. The report form never runs without one.", 409
    if not workspace.is_public:
        return "Make the Trust Center public first. The report form is one of its pages.", 409
    return None


def _link_gone() -> ServiceResult[Any]:
    return ServiceResult.failure("This link no longer works. Send the report again.", 404)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


_SUBJECTS = {
    "confirm": "Confirm your security report to {name}",
    "link": "Your security report to {name}",
}


def _mail(to: str, kind: str, workspace: Any, link: str) -> None:
    """One researcher email. A failure is logged, not raised: the page already showed the next step."""
    context = {"workspace_name": workspace.display_name, "link": link, "base_url": get_base_url()}
    message = EmailMultiAlternatives(
        subject=_SUBJECTS[kind].format(name=workspace.display_name),
        body=render_to_string(f"security_reports/emails/{kind}.txt", context),
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=[to],
    )
    message.attach_alternative(render_to_string(f"security_reports/emails/{kind}.html.j2", context), "text/html")
    try:
        message.send()
    except Exception:
        logger.warning("Could not send the %s email for a security report to workspace %s", kind, workspace.pk)
