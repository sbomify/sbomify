from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinLengthValidator, MinValueValidator, RegexValidator
from django.db import models, transaction
from django.db.models.functions import Lower
from django.utils import timezone
from django.utils.text import slugify

from sbomify.apps.audit.models import RETENTION_DEFAULT_DAYS, RETENTION_MAX_DAYS, RETENTION_MIN_DAYS
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.utils import generate_id, number_to_random_token

if TYPE_CHECKING:
    from sbomify.apps.core.models import User
    from sbomify.apps.documents.models import Document
    from sbomify.apps.sboms.models import Component

RESERVED_SLUGS = frozenset(
    {
        "www",
        "api",
        "app",
        "mail",
        "ftp",
        "admin",
        "staging",
        "dev",
        "test",
        "status",
        "blog",
        "docs",
        "help",
        "support",
    }
)


def validate_slug_not_reserved(value: str) -> None:
    if value.lower() in RESERVED_SLUGS:
        raise ValidationError(f'"{value}" is a reserved name and cannot be used as a slug.')


def generate_unique_slug(name: str, exclude_pk: int | None = None) -> str:
    """Generate a unique slug for a Team from a display name.

    Uses django.utils.text.slugify (ASCII-only), truncates to 63 chars,
    ensures >= 3 chars, and appends -2, -3, etc. for uniqueness.
    Skips reserved slugs (e.g. "app", "api", "www").
    """
    base = slugify(name, allow_unicode=False)
    # Strip leading/trailing hyphens (slugify may leave them for edge cases)
    base = base.strip("-")
    if len(base) < 3:
        base = (base or "workspace").ljust(3, "0")
    # Truncate to 63 chars (DNS label limit)
    base = base[:63].rstrip("-")

    candidate = base
    suffix = 2
    while True:
        if candidate not in RESERVED_SLUGS:
            qs = Workspace.objects.filter(slug=candidate)
            if exclude_pk is not None:
                qs = qs.exclude(pk=exclude_pk)
            if not qs.exists():
                return candidate
        # Make room for the suffix
        max_base_len = 63 - len(f"-{suffix}")
        candidate = f"{base[:max_base_len].rstrip('-')}-{suffix}"
        suffix += 1


def format_workspace_name(name: str) -> str:
    """
    Format a workspace name from a given name/company.

    This function centralizes workspace naming to support future i18n.
    The possessive format (name's Workspace) may need locale-specific
    handling for languages that don't use apostrophe-s for possession.

    Args:
        name: The name to use (company name, user's first name, etc.)

    Returns:
        A formatted workspace name string
    """
    # TODO: Before launching in non-English markets, use django.utils.translation.gettext and
    # consider locale-specific possessive patterns
    return f"{name}'s Workspace"


def get_team_name_for_user(user: User) -> str:
    """
    Get the team name for a user based on available information.

    Prioritizes first_name, then extracts a clean name from username
    (handling email-based usernames like "user@example.com" or "user.example.com").

    Args:
        user: The user to generate a team name for

    Returns:
        A human-friendly team name string
    """
    if user.first_name:
        return format_workspace_name(user.first_name)

    if hasattr(user, "username") and user.username:
        # Extract clean name from email-based usernames
        # Examples:
        #   "john@example.com" -> "john"
        #   "john.example.com" -> "john"
        #   "john.example.com_1" -> "john"
        #   "alice" -> "alice"
        username = user.username

        # First, remove any numbered suffix (e.g., "_1", "_2")
        if "_" in username:
            username = username.split("_")[0]

        # Then extract the part before @ or . (whichever comes first)
        if "@" in username:
            name = username.split("@")[0]
        elif "." in username:
            name = username.split(".")[0]
        else:
            name = username

        return format_workspace_name(name)

    return "My Workspace"


# CRA checklist 4.1.4's stated minimum: Critical <=7 days, High <=30,
# Medium <=90, Low best-effort. A callable default because Django requires
# one for mutable field defaults — a shared dict would leak edits between
# rows.
CRA_DEFAULT_PATCH_SLA_DAYS: dict[str, int | None] = {
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": None,
}


def default_patch_sla_days() -> dict[str, int | None]:
    return dict(CRA_DEFAULT_PATCH_SLA_DAYS)


class Workspace(models.Model):
    class Plan(models.TextChoices):
        COMMUNITY = "community", "Community"
        BUSINESS = "business", "Business"
        ENTERPRISE = "enterprise", "Enterprise"

    class Meta:
        # The app label is still teams, so the table name is pinned.
        db_table = "workspaces_workspaces"
        indexes = [
            models.Index(fields=["key"]),
            models.Index(fields=["slug"]),
            models.Index(fields=["custom_domain"]),
            # Composite index for verification task queries
            models.Index(fields=["custom_domain_validated", "custom_domain_last_checked_at"]),
            # Dashboard and analytics indexes
            models.Index(fields=["created_at"]),
            models.Index(fields=["billing_plan"]),
            models.Index(fields=["is_public"]),
        ]
        ordering = ["name"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(
                    # Both IDs present
                    (
                        models.Q(billing_plan_limits__stripe_subscription_id__isnull=False)
                        & models.Q(billing_plan_limits__stripe_customer_id__isnull=False)
                    )
                    |
                    # Both IDs null
                    (
                        models.Q(billing_plan_limits__stripe_subscription_id__isnull=True)
                        & models.Q(billing_plan_limits__stripe_customer_id__isnull=True)
                    )
                ),
                name="valid_billing_relationship",
            ),
            # The audit log's delete trigger reads this column. Holding the
            # bounds in the database too means no write path can set a window
            # short enough to purge the record of the change that set it.
            models.CheckConstraint(
                condition=models.Q(audit_log_retention_days__gte=RETENTION_MIN_DAYS)
                & models.Q(audit_log_retention_days__lte=RETENTION_MAX_DAYS),
                name="workspace_audit_retention_in_bounds",
            ),
        ]

    key = models.CharField(max_length=30, unique=True, null=True, validators=[MinLengthValidator(9)])
    slug = models.SlugField(
        max_length=63,
        unique=True,
        null=True,
        blank=True,
        validators=[
            MinLengthValidator(3),
            RegexValidator(
                regex=r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$",
                message="Slug must contain only lowercase letters, numbers, and hyphens, "
                "and must not start or end with a hyphen.",
            ),
            validate_slug_not_reserved,
        ],
    )
    name = models.CharField(max_length=255)
    sbom_freshness_days = models.PositiveIntegerField(
        null=True,
        blank=True,
        help_text=(
            "Days an SBOM stays current before its component is flagged stale. Empty means no freshness policy."
        ),
    )
    # CRA checklist 4.1.4 wants a published Patch SLA Matrix: maximum target
    # fix time by severity. Defaulted rather than nullable so a workspace that
    # never opens the setting still has a defensible, stated policy — an
    # unset SLA is what makes the compliance KPI uncomputable.
    patch_sla_days = models.JSONField(
        default=default_patch_sla_days,
        blank=True,
        help_text=(
            "Maximum days to remediate by severity (CRA checklist 4.1.4). "
            "A severity mapped to null is best-effort and excluded from the "
            "SLA compliance KPI."
        ),
    )
    created_at = models.DateTimeField(auto_now_add=True)
    branding_info = models.JSONField(default=dict)
    has_completed_wizard = models.BooleanField(default=False)
    onboarding_goal = models.TextField(blank=True, default="")
    default_support_period_years = models.PositiveSmallIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(5), MaxValueValidator(100)],
        help_text="Default support period for new product assessments. Product support dates take precedence.",
    )
    is_public = models.BooleanField(
        default=True, help_text="Controls whether the workspace Trust Center is publicly accessible."
    )
    billing_plan = models.CharField(max_length=30, null=True, choices=Plan.choices)
    billing_plan_limits = models.JSONField(null=True)  # As enterprise plan can have varying limits
    has_selected_billing_plan = models.BooleanField(default=False)
    custom_domain = models.CharField(max_length=255, unique=True, null=True, blank=True)
    custom_domain_validated = models.BooleanField(default=False)
    custom_domain_verification_failures = models.PositiveIntegerField(default=0)
    custom_domain_last_checked_at = models.DateTimeField(null=True, blank=True)
    tea_enabled = models.BooleanField(
        default=False,
        help_text="Enable Transparency Exchange API (TEA) for this workspace",
    )
    publish_vulnerability_posture = models.BooleanField(
        default=False,
        help_text=(
            "Publish the vulnerability posture of a release on the public Trust Center. "
            "Off by default: which vulnerabilities a workspace is carrying is its own to "
            "disclose, and a Trust Center is readable by anyone holding the link."
        ),
    )
    csaf_feed_updated_at = models.DateTimeField(
        null=True,
        blank=True,
        editable=False,
        help_text=(
            "When this workspace's CSAF TLP:WHITE distribution last changed. Bumped whenever a "
            "public advisory is written or deleted, because a marker aggregated from the advisories "
            "still present would move backwards when one is removed and a polling aggregator would "
            "miss the removal."
        ),
    )
    # The workspace's own advisory numbering, for a team that already publishes
    # under a scheme or is moving from a platform that issued numbers in it.
    # Blank keeps the generated ``<NAME>-SA`` prefix.
    advisory_id_prefix = models.CharField(
        max_length=20,
        blank=True,
        default="",
        help_text="Prefix for new security advisory ids, e.g. ACME-SA. Blank uses one derived from the name.",
    )
    advisory_id_start_at = models.PositiveIntegerField(
        default=1,
        validators=[MinValueValidator(1), MaxValueValidator(999_999)],
        help_text="Lowest number a new security advisory id may take in each year's sequence.",
    )
    audit_log_retention_days = models.PositiveIntegerField(
        default=RETENTION_DEFAULT_DAYS,
        validators=[MinValueValidator(RETENTION_MIN_DAYS), MaxValueValidator(RETENTION_MAX_DAYS)],
        help_text="Days an audit log event is kept before it is deleted. The database refuses earlier deletion.",
    )
    security_txt_config = models.JSONField(
        default=dict,
        blank=True,
        help_text="RFC 9116 security.txt configuration. Keys: enabled (bool), expires (ISO 8601), "
        "contact_id (str), policy_url (str), encryption_urls (list[str]), encryption_url (str, legacy), "
        "acknowledgments_url (str), canonical_url (str), hiring_url (str), preferred_languages (str)",
    )
    # Pinned to the names the Team model gave them, so user.team_set and a
    # filter(team=...) on users read the same after the rename.
    members: models.ManyToManyField[User, Any] = models.ManyToManyField(
        settings.AUTH_USER_MODEL, through="Member", related_name="team_set", related_query_name="team"
    )

    def __str__(self) -> str:
        return f"{self.name} ({self.pk})"

    def delete(self, *args: Any, **kwargs: Any) -> Any:
        """Lock the workspace's products, in key order, before Django collects anything to delete.

        A release edit locks its product and then the release, and the
        products' own pre_delete handlers lock rows of theirs, so the products
        are locked before any of that runs.
        """
        from sbomify.apps.sboms.models import Product

        with transaction.atomic():
            list(Product.objects.select_for_update().filter(team=self).order_by("pk").values_list("pk"))
            return super().delete(*args, **kwargs)

    @property
    def display_name(self) -> str:
        """
        User-friendly workspace name.

        Removes a trailing "'s Workspace"/"'s Workspace"/"Workspace" suffix if present,
        otherwise returns the raw name. Avoids brittle substring replacement.
        """
        if not self.name:
            return "Workspace"

        trimmed = str(self.name).strip()
        lowered = trimmed.casefold()

        # Remove explicit "'s workspace"/"'s workspace" suffixes
        for suffix in ("'s workspace", "\u2019s workspace"):
            if lowered.endswith(suffix):
                return trimmed[: -len(suffix)].rstrip()

        # Remove trailing "workspace" if it's the last word
        workspace_suffix = "workspace"
        if lowered.endswith(workspace_suffix):
            return trimmed[: -len(workspace_suffix)].rstrip(" -\u2013\u2014_:")

        return trimmed

    @property
    def public_url(self) -> str | None:
        """
        Return the public URL for this workspace's Trust Center.

        Returns:
            URL string if workspace is public and has a key, None otherwise.

        Usage:
            In templates: {{ team.public_url }}
            In views: team.public_url
        """
        if not self.key or not self.is_public:
            return None

        from django.urls import reverse

        return reverse("core:workspace_public", kwargs={"workspace_key": self.key})

    def can_be_private(self) -> bool:
        """
        Determine if this workspace can be set to private based on billing status.
        """
        from sbomify.apps.billing.config import is_billing_enabled

        if not is_billing_enabled():
            return True

        plan = (self.billing_plan or "").strip().lower()
        if not plan:
            return False

        allowed_plans = {choice.value for choice in Workspace.Plan}
        if plan in allowed_plans:
            return plan != Workspace.Plan.COMMUNITY

        # Custom plan keys that exist in BillingPlan are treated as paid/allowed
        if BillingPlan.objects.filter(key__iexact=plan).exists():
            return True

        return False

    @property
    def is_in_grace_period(self) -> bool:
        """Check if team is in payment grace period."""
        from django.conf import settings

        from sbomify.apps.billing.config import is_billing_enabled

        if not is_billing_enabled():
            return False

        limits = self.billing_plan_limits or {}
        if limits.get("subscription_status") != "past_due":
            return False

        failed_at_str = limits.get("payment_failed_at")
        if not failed_at_str:
            # If past_due but no date, assume grace period (safe default vs lockout)
            return True

        try:
            import datetime

            failed_at = datetime.datetime.fromisoformat(failed_at_str)
            grace_days = getattr(settings, "PAYMENT_GRACE_PERIOD_DAYS", 3)
            return (timezone.now() - failed_at).days <= grace_days
        except (ValueError, TypeError):
            return True

    @property
    def is_payment_restricted(self) -> bool:
        """Check if team is restricted due to payment failure (past grace period)."""
        from sbomify.apps.billing.config import is_billing_enabled

        if not is_billing_enabled():
            return False

        limits = self.billing_plan_limits or {}
        if limits.get("subscription_status") != "past_due":
            return False
        return not self.is_in_grace_period

    def save(self, *args: Any, **kwargs: Any) -> None:
        is_new = self.pk is None
        current_plan = (self.billing_plan or "").strip().lower()

        is_paid_plan = bool(current_plan) and current_plan != Workspace.Plan.COMMUNITY

        # Default paid plans to private only at creation time (opt-in later for upgrades)
        if is_new and is_paid_plan and self.is_public:
            self.is_public = False

        # Community or unset (anything not in paid plans) must remain public
        if (not self.can_be_private()) and (not self.is_public):
            self.is_public = True
            # If we're forcing public due to plan constraints, ensure it gets saved
            if "update_fields" in kwargs:
                # Convert to set to avoid duplicates, then list for compatibility
                fields = set(kwargs["update_fields"])
                fields.add("is_public")
                kwargs["update_fields"] = list(fields)

        # Track custom_domain and slug changes for cache invalidation
        old_custom_domain = None
        old_slug = None
        if not is_new:
            try:
                old_instance = Workspace.objects.only("custom_domain", "slug").get(pk=self.pk)
                old_custom_domain = old_instance.custom_domain
                old_slug = old_instance.slug
            except Workspace.DoesNotExist:
                pass

        super().save(*args, **kwargs)

        # Invalidate cache if custom_domain changed
        new_custom_domain = self.custom_domain
        if old_custom_domain != new_custom_domain:
            from sbomify.apps.teams.utils import invalidate_custom_domain_cache

            # Invalidate both old and new domains
            if old_custom_domain:
                invalidate_custom_domain_cache(old_custom_domain)
            if new_custom_domain:
                invalidate_custom_domain_cache(new_custom_domain)

        # Invalidate cache if slug changed
        new_slug = self.slug
        if old_slug != new_slug:
            from sbomify.apps.teams.utils import invalidate_trust_center_slug_cache

            if old_slug:
                invalidate_trust_center_slug_cache(old_slug)
            if new_slug:
                invalidate_trust_center_slug_cache(new_slug)

        if not is_new or self.key is not None:
            return

        self.key = number_to_random_token(self.pk)
        # Auto-generate slug from display_name if not set
        if not self.slug:
            self.slug = generate_unique_slug(self.display_name, exclude_pk=self.pk)
        super().save(update_fields=["key", "slug"])

        # Clear any negative cache entry for the auto-generated slug so the
        # new trust center subdomain is resolvable immediately.
        if self.slug:
            from sbomify.apps.teams.utils import invalidate_trust_center_slug_cache

            invalidate_trust_center_slug_cache(self.slug)

    def get_or_create_company_wide_component(self) -> Component:
        """Get or create the company-wide component for storing company documents.

        This component is used to store company-wide documents like NDAs.
        It is not visible in normal component lists and has visibility=PUBLIC.

        Returns:
            Component instance for company-wide documents.
        """
        from sbomify.apps.sboms.models import Component

        component_name = "Workspace NDA"
        component, created = Component.objects.get_or_create(
            team=self,
            name=component_name,
            defaults={
                "component_type": Component.ComponentType.DOCUMENT,
                "visibility": Component.Visibility.PUBLIC,
                "is_global": True,
            },
        )

        # Ensure visibility is PUBLIC (update existing if needed)
        if component.visibility != Component.Visibility.PUBLIC:
            component.visibility = Component.Visibility.PUBLIC
            component.is_global = True
            component.save()
        elif created:
            component.is_global = True
            component.save()

        return component

    def get_company_nda_document(self) -> Document | None:
        """Get the company-wide NDA document.

        Returns:
            Document instance or None if no company-wide NDA exists.
        """
        from sbomify.apps.documents.models import Document

        # Handle case where branding_info is None (can happen with legacy data)
        branding_info = self.branding_info or {}
        company_nda_id = branding_info.get("company_nda_document_id")
        if company_nda_id:
            try:
                return Document.objects.get(id=company_nda_id)
            except Document.DoesNotExist:
                pass

        return None

    def requires_nda_for_gated_access(self) -> bool:
        """Check if this team requires NDA signing for gated access.

        Returns:
            bool: True if the workspace has a company-wide NDA document,
                  False otherwise.
        """
        return self.get_company_nda_document() is not None


class Member(models.Model):
    class Meta:
        db_table = "workspaces_members"
        unique_together = ("user", "team")
        indexes = [
            models.Index(fields=["team", "role"], name="workspace_member_role_idx"),
        ]
        constraints = [
            # ``choices`` is not enforced by the database and ``save()`` skips
            # full_clean(), which is how ``role="member"`` survived for years as a
            # value the code did not recognise — accepted by every persistence
            # path, matched by no role check, and worked around by comments in
            # three files. This constraint is what stops another one appearing:
            # it covers bulk_create(), raw SQL, fixtures and admin actions alike.
            models.CheckConstraint(
                condition=models.Q(role__in=[role for role, _label in settings.WORKSPACE_SUPPORTED_ROLES]),
                name="member_role_is_supported",
            ),
        ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    team = models.ForeignKey(Workspace, on_delete=models.CASCADE, db_column="workspace_id")
    role = models.CharField(max_length=255, choices=settings.WORKSPACE_SUPPORTED_ROLES)
    is_default_team = models.BooleanField(default=False, db_column="is_default_workspace")
    joined_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.user.username} - {self.team.name} ({self.team.pk})"


def calculate_invitation_expiry() -> Any:
    return timezone.now() + timedelta(days=settings.INVITATION_EXPIRY_DAYS)


class Invitation(models.Model):
    class Meta:
        db_table = "workspaces_invitations"
        unique_together = ("team", "email")
        indexes = [
            models.Index(fields=["email"]),
            models.Index(fields=["expires_at"]),
        ]
        constraints = [
            # The invitable set, not merely "not bot". Constraining only the bot
            # case left every other unrecognised value insertable here, and an
            # invitation is a deferred Member row: the bad value sat until accept
            # time and then failed against member_role_is_supported, turning a
            # write nobody validated into an IntegrityError for whoever clicked
            # the link. Covers every persistence path — bulk_create(), raw SQL,
            # fixtures, admin — that bypasses full_clean(). The clean() below
            # gives the normal form flow a friendlier ValidationError first.
            models.CheckConstraint(
                condition=models.Q(role__in=[role for role, _label in settings.WORKSPACE_INVITABLE_ROLES]),
                name="invitation_role_is_invitable",
            ),
        ]

    team = models.ForeignKey(Workspace, on_delete=models.CASCADE, db_column="workspace_id")
    token = models.UUIDField(default=uuid.uuid4, unique=True)
    email = models.EmailField()
    # Invitable roles only — ``bot`` is reserved for synthetic OIDC
    # identities and is forbidden on Invitation rows (CheckConstraint
    # above + Python clean() below). ``guest`` IS valid here because
    # the trust-center auto-accept flow creates guest-role invitations.
    # InviteUserForm UI further restricts choices but the model layer
    # allows the broader set so non-UI flows work. ``operator`` is invited
    # like any other internal role and needs no special handling.
    role = models.CharField(max_length=255, choices=settings.WORKSPACE_INVITABLE_ROLES)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(default=calculate_invitation_expiry)
    # Who issued it, read again at accept time: an owner invitation only makes
    # someone an owner while its issuer is still an owner. Null on rows written
    # before this was recorded, and on trust-center guest invitations.
    invited_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    @property
    def granted_role(self) -> str:
        """The role accepting this invitation gives.

        An invitation gives no more than its issuer could still grant at accept
        time:

        * owner needs an issuer who is still an owner; otherwise (or with no
          recorded issuer) it gives admin;
        * admin and owner from a recorded issuer who no longer holds
          ``member:manage`` here (removed or demoted) give member at most.

        Revoking the issuer's pending invitations when they lose
        ``member:manage`` (``_revoke_invitations_of_former_manager`` below) is
        the primary control; this keeps a row that escaped it from re-granting
        administrative power. Invitations with no recorded issuer (legacy rows,
        trust-center guest invitations) keep their non-owner role.
        """
        from sbomify.apps.core.authz import ROLE_ADMIN, ROLE_MEMBER, ROLE_OWNER, can

        privileged = self.role in (ROLE_OWNER, ROLE_ADMIN)
        if self.invited_by is not None and privileged and not can(self.invited_by, "member:manage", self.team):
            return ROLE_MEMBER
        if self.role != ROLE_OWNER:
            return self.role
        if self.invited_by is not None and can(self.invited_by, "member:grant_owner", self.team):
            return ROLE_OWNER
        return ROLE_ADMIN

    def get_granted_role_display(self) -> str:
        role = self.granted_role
        return str(dict(settings.WORKSPACE_INVITABLE_ROLES).get(role, role))

    def clean(self) -> None:
        # Friendly Python-level guard, invoked by Django forms and any
        # caller that explicitly runs full_clean(). The DB
        # CheckConstraint above is the actual defense — it catches
        # bulk_create(), raw SQL, fixture loading, AND direct
        # ``Invitation.objects.create()`` (which doesn't call clean()).
        # Keeping clean() here means form-based flows get a nice
        # ValidationError before the DB throws IntegrityError.
        #
        # We deliberately do NOT override ``save()`` to call
        # ``full_clean()``: that would enforce every field's ``choices`` at the
        # Python level on paths that never asked for validation. Role values are
        # guarded at the database instead — ``Member.member_role_is_supported``
        # and ``Invitation.invitation_role_is_invitable`` — which is what closed
        # the gap that let ``role="member"`` exist for years as a value the code
        # did not recognise. The security-critical case (``role="bot"``) is
        # covered by the invitable set excluding it.
        super().clean()
        if self.role == "bot":
            from django.core.exceptions import ValidationError

            raise ValidationError(
                {"role": "role='bot' is reserved for OIDC trusted-publisher identities and cannot be invited."}
            )

    def __str__(self) -> str:
        return f"{self.team.name}({self.team.pk}) - {self.email} - {self.role}"

    @property
    def has_expired(self) -> bool:
        """
        Check if the invitation has expired.
        """
        return timezone.now() > self.expires_at


def _revoke_invitations_of_former_manager(instance: Member, **kwargs: Any) -> None:
    """Withdraw the invitations a member issued once they can no longer issue them.

    Removing a member or moving them below ``member:manage`` leaves their pending
    invitations in place otherwise, and accepting one later re-grants the role
    they were stripped of, to them or to an address they control. Bound to the
    model signals so every removal and role-change path is covered.
    """
    from sbomify.apps.core.authz import ADMINISTER

    if kwargs.get("raw"):
        return
    if kwargs.get("signal") is models.signals.post_save:
        # A new membership has issued nothing here, and a save that did not
        # write the role cannot have taken the capability away.
        update_fields = kwargs.get("update_fields")
        if kwargs.get("created") or instance.role in ADMINISTER:
            return
        if update_fields is not None and "role" not in update_fields:
            return
    Invitation.objects.filter(team_id=instance.team_id, invited_by_id=instance.user_id).delete()


models.signals.post_save.connect(
    _revoke_invitations_of_former_manager, sender=Member, dispatch_uid="teams_revoke_invitations_on_member_save"
)
# pre_delete, not post_delete: when the issuing user is deleted, the collector
# clears ``Invitation.invited_by`` (SET_NULL) before any post_delete fires, and
# the invitations could no longer be found by issuer.
models.signals.pre_delete.connect(
    _revoke_invitations_of_former_manager, sender=Member, dispatch_uid="teams_revoke_invitations_on_member_delete"
)


class ContactProfile(models.Model):
    """Workspace-level contact profile shared across components.

    A profile contains one or more ContactEntity objects, each representing
    an organization, company, or individual with specific roles (manufacturer,
    supplier, author) and their associated contact persons.
    """

    class Meta:
        db_table = "workspaces_contact_profiles"
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(
                fields=["team"],
                condition=models.Q(is_default=True),
                name="unique_default_contact_profile_per_team",
            ),
            # Unique name per team, but only for shared (non-component-private) profiles
            models.UniqueConstraint(
                fields=["team", "name"],
                condition=models.Q(is_component_private=False),
                name="unique_shared_contact_profile_name_per_team",
            ),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    team = models.ForeignKey(
        Workspace, on_delete=models.CASCADE, related_name="contact_profiles", db_column="workspace_id"
    )
    name = models.CharField(max_length=255)
    is_default = models.BooleanField(default=False)
    is_component_private = models.BooleanField(
        default=False,
        help_text="If True, this profile is owned by a specific component and not shared at workspace level",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Ensure only one default profile per team and prevent component-private profiles from being default."""
        # Component-private profiles cannot be set as default
        if self.is_component_private:
            self.is_default = False
        elif self.is_default and self.team_id:
            ContactProfile.objects.filter(team=self.team, is_default=True).exclude(pk=self.pk).update(is_default=False)
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.name} ({self.team_id})"


class ContactEntity(models.Model):
    """Entity (Organization/Company) within a contact profile.

    Represents an organization or company associated with a contact profile.
    An entity can be a manufacturer, supplier, author, or a combination of roles.
    Each profile can have at most one manufacturer and one supplier entity.
    Each entity must have at least one contact for communication info.

    Role types:
        - Manufacturer: Organization that manufactures the component
        - Supplier: Organization that supplies the component
        - Author: Group of individual authors (no organization info required)

    When is_author is the ONLY role selected:
        - name and email are optional (authors are individuals, not organizations)
        - Only contacts are required (the actual author individuals)
    """

    class Meta:
        db_table = "workspaces_contact_entities"
        unique_together = ("profile", "name")
        ordering = ["name"]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    profile = models.ForeignKey(ContactProfile, on_delete=models.CASCADE, related_name="entities")
    name = models.CharField(max_length=255, blank=True)  # Optional for author-only entities
    email = models.EmailField(blank=True)  # Optional for author-only entities
    phone = models.CharField(max_length=50, blank=True)
    address = models.TextField(blank=True)
    website_urls = models.JSONField(default=list, blank=True)
    is_manufacturer = models.BooleanField(default=False)
    is_supplier = models.BooleanField(default=False)
    is_author = models.BooleanField(
        default=False, help_text="Entity groups individual authors (no organization info required)"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def is_author_only(self) -> bool:
        """Check if this entity only has the Author role (no Manufacturer/Supplier)."""
        return self.is_author and not self.is_manufacturer and not self.is_supplier

    def clean(self) -> None:
        """Validate entity constraints.

        Note: There's a theoretical race condition between validation and save.
        This is mitigated by the API layer using transactions (atomic blocks).
        For stricter enforcement, consider a database partial unique index.
        """
        from django.core.exceptions import ValidationError

        # At least one role must be selected
        if not (self.is_manufacturer or self.is_supplier or self.is_author):
            raise ValidationError("At least one role (Manufacturer, Supplier, or Author) must be selected")

        # If not author-only, name and email are required
        if not self.is_author_only:
            if not self.name:
                raise ValidationError("Entity name is required for Manufacturer/Supplier entities")
            if not self.email:
                raise ValidationError("Entity email is required for Manufacturer/Supplier entities")

        # Skip duplicate checks if profile is not saved yet (new profile creation)
        # For unsaved profiles, there can't be any existing entities anyway
        if not self.profile or not self.profile.pk:
            return

        if self.is_manufacturer:
            existing = ContactEntity.objects.filter(profile=self.profile, is_manufacturer=True).exclude(pk=self.pk)
            if existing.exists():
                raise ValidationError("A profile can have only one manufacturer entity")

        if self.is_supplier:
            existing = ContactEntity.objects.filter(profile=self.profile, is_supplier=True).exclude(pk=self.pk)
            if existing.exists():
                raise ValidationError("A profile can have only one supplier entity")

    def clean_contacts(self) -> None:
        """Validate contacts for CycloneDX compliance.

        Note: For backward compatibility with legacy API, entities without contacts
        are allowed. The new entity-based API enforces contacts in _upsert_entities().
        This method is kept for documentation but doesn't enforce the constraint.
        """
        pass

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Override save to ensure validation is always called."""
        self.full_clean()
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.name} ({self.profile_id})"


class ContactProfileContact(models.Model):
    """Contact person information associated with a contact entity.

    Represents an individual contact person within an entity. A contact can have
    multiple roles (author, security contact, technical contact) indicated by
    boolean flags. This allows the same person to serve multiple functions.

    Role flags:
        - is_author: Person who authored the SBOM (CycloneDX metadata.authors)
        - is_security_contact: Security/vulnerability reporting contact (CRA requirement)
        - is_technical_contact: Technical point of contact

    Constraints:
        - Only ONE security contact per profile (across all entities)
    """

    class Meta:
        db_table = "workspaces_contact_profile_contacts"
        unique_together = ("entity", "name", "email")
        ordering = ["order", "name"]
        indexes = [
            models.Index(fields=["is_author"], name="contact_is_author_idx"),
            models.Index(fields=["is_security_contact"], name="contact_is_security_idx"),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    entity = models.ForeignKey(ContactEntity, on_delete=models.CASCADE, related_name="contacts")
    name = models.CharField(max_length=255)
    email = models.EmailField()
    phone = models.CharField(max_length=50, blank=True, null=True)
    order = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    # Role flags - a contact can have multiple roles
    is_author = models.BooleanField(
        default=False, help_text="Person who authored the SBOM (appears in metadata.authors)"
    )
    is_security_contact = models.BooleanField(
        default=False, help_text="Security/vulnerability reporting contact (CRA requirement). Only one per profile."
    )
    is_technical_contact = models.BooleanField(default=False, help_text="Technical point of contact")

    def clean(self) -> None:
        """Validate contact constraints.

        Ensures only one security contact exists per profile (across all entities).
        """
        from django.core.exceptions import ValidationError

        if not self.is_security_contact:
            return

        # Check if another security contact exists in this profile
        if not self.entity_id:
            return

        # Get the profile through the entity
        try:
            profile = self.entity.profile
        except (ContactEntity.DoesNotExist, AttributeError):
            return

        if not profile or not profile.pk:
            return

        # Find any existing security contact in this profile (across all entities)
        existing_security_contacts = ContactProfileContact.objects.filter(
            entity__profile=profile, is_security_contact=True
        ).exclude(pk=self.pk)

        if existing_security_contacts.exists():
            raise ValidationError(
                "A security contact already exists in this profile. "
                "Each profile can have only one security/vulnerability reporting contact."
            )

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Override save to run validation by default.

        Set perform_validation=False to skip full_clean() for performance-sensitive
        bulk operations. Note: skipping validation bypasses the security contact
        uniqueness constraint.
        """
        perform_validation = kwargs.pop("perform_validation", True)
        if perform_validation:
            self.full_clean()
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.name} ({self.entity_id})"


class Supplier(models.Model):
    """A vendor this workspace collects SBOMs and documents FROM.

    Deliberately separate from :class:`ContactEntity` and its ``is_supplier``
    flag, which is SBOM *metadata*: the party named inside a document as the
    supplier of the software that document describes. That is a fact about an
    artifact. This is a party we chase for artifacts, with delivery state of its
    own. One record cannot mean both without the tracking view answering the
    wrong question.

    Scoped to the workspace rather than a product because a vendor usually
    supplies several, so a per-product supplier has no single answer for one
    that spans them. Which product a given ask concerns belongs on the request,
    not here.
    """

    class Meta:
        db_table = "workspaces_suppliers"
        ordering = ["name"]
        constraints = [
            # On Lower(name), not the raw column. clean() rejects a case variant
            # but two concurrent inserts of "Acme" and "ACME" both pass it and
            # both commit, because a case-sensitive constraint does not consider
            # them equal. The database has to hold the invariant clean() only
            # reports on.
            models.UniqueConstraint(Lower("name"), "team", name="unique_supplier_name_per_team"),
        ]
        indexes = [
            models.Index(fields=["team", "name"], name="workspace_supplier_name_idx"),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    team = models.ForeignKey(Workspace, on_delete=models.CASCADE, related_name="suppliers", db_column="workspace_id")
    name = models.CharField(max_length=255, help_text="The vendor organization's name")
    contact_name = models.CharField(
        max_length=255,
        blank=True,
        default="",
        help_text="Who to address at the vendor. Optional: a shared alias often has no person behind it",
    )
    contact_email = models.EmailField(
        blank=True,
        default="",
        help_text="Where requests are sent. Blank until known, so a vendor can be tracked before a contact is found",
    )
    website = models.URLField(blank=True, default="", max_length=500)
    notes = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def clean(self) -> None:
        # Names differing only by surrounding whitespace or case read as
        # duplicates to a human but not to the unique constraint, and a supplier
        # list is exactly where the same vendor gets entered twice.
        self.name = (self.name or "").strip()
        if not self.name:
            raise ValidationError({"name": "Supplier name is required"})
        clash = Supplier.objects.filter(team=self.team, name__iexact=self.name).exclude(pk=self.pk)
        if clash.exists():
            raise ValidationError({"name": "A supplier with this name already exists in this workspace"})

    def __str__(self) -> str:
        return f"{self.name} ({self.team_id})"
