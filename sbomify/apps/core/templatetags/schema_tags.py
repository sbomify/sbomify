from __future__ import annotations

import json
from typing import Any

from django import template
from django.utils.safestring import mark_safe

from sbomify.apps.billing.models import BillingPlan

register = template.Library()


@register.simple_tag
def schema_org_metadata() -> Any:
    """
    Generate schema.org metadata for the application, including the stored plan prices.
    """
    # Get all non-community billing plans
    # Handle database errors gracefully (e.g., during test failures or transaction issues)
    from django.db import DatabaseError, InternalError

    try:
        plans = list(BillingPlan.objects.exclude(key="community"))
    except (InternalError, DatabaseError):
        # If database query fails (e.g., transaction aborted), return empty schema
        plans = []

    schema = {
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": "SBOMify",
        "description": (
            "SBOMify is a powerful Software Bill of Materials (SBOM) management platform that helps "
            "organizations track, analyze, and manage their software dependencies and security vulnerabilities."
        ),
        "applicationCategory": "BusinessApplication",
        "operatingSystem": "Web",
        "offers": [],
    }

    for plan in plans:
        # Every page renders this tag, so it reads the stored prices and leaves a plan without any out.
        plan_prices = {}

        if plan.monthly_price_discounted is not None:
            plan_prices["monthly"] = float(plan.monthly_price_discounted)
        elif plan.monthly_price is not None:
            plan_prices["monthly"] = float(plan.monthly_price)

        if plan.annual_price_discounted is not None:
            plan_prices["annual"] = float(plan.annual_price_discounted)
        elif plan.annual_price is not None:
            plan_prices["annual"] = float(plan.annual_price)

        # Add monthly offer if available
        if "monthly" in plan_prices:
            schema["offers"].append(  # type: ignore[attr-defined]
                {
                    "@type": "Offer",
                    "name": f"{plan.name} - Monthly",
                    "price": plan_prices["monthly"],
                    "priceCurrency": "USD",
                    "priceSpecification": {
                        "@type": "UnitPriceSpecification",
                        "price": plan_prices["monthly"],
                        "priceCurrency": "USD",
                        "billingDuration": "P1M",
                        "billingIncrement": 1,
                    },
                }
            )

        # Add annual offer if available
        if "annual" in plan_prices:
            schema["offers"].append(  # type: ignore[attr-defined]
                {
                    "@type": "Offer",
                    "name": f"{plan.name} - Annual",
                    "price": plan_prices["annual"],
                    "priceCurrency": "USD",
                    "priceSpecification": {
                        "@type": "UnitPriceSpecification",
                        "price": plan_prices["annual"],
                        "priceCurrency": "USD",
                        "billingDuration": "P1Y",
                        "billingIncrement": 1,
                    },
                }
            )

    json_ld = json.dumps(schema)
    # mark_safe is safe here because the schema is built only from trusted backend data (billing plans, Stripe prices),
    # and json.dumps ensures proper escaping. No user-supplied data is included in the output.
    return mark_safe(f'<script type="application/ld+json">{json_ld}</script>')  # nosec
