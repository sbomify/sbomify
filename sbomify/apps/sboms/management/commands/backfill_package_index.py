"""Read the searchable SBOMs into the package index.

Uploads and release changes keep the index current from then on. Everything
uploaded before the index existed is unread, which this fills; a search also
enqueues what it finds unread, so running this is about doing it all at once.

Components with the newest uploads go first, so an interrupted run has already
done the part a search most likely asks about. Safe to re-run: an artifact the
index holds is not read again, and one that could not be read is left marked
unless ``--retry-unreadable`` is given.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict
from typing import Any

from django.core.management.base import BaseCommand
from django.db.models import Max

from sbomify.apps.sboms.models import SBOM
from sbomify.apps.sboms.package_index import sync_component_packages
from sbomify.logging import getLogger

logger = getLogger(__name__)


class Command(BaseCommand):
    help = "Read the searchable SBOMs into the package index."

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument("--component", dest="component_id", help="Only this component.")
        parser.add_argument(
            "--retry-unreadable",
            action="store_true",
            help="Read again the artifacts that could not be read before.",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        sboms = SBOM.objects.filter(bom_type=SBOM.BomType.SBOM)
        if options["component_id"]:
            sboms = sboms.filter(component_id=options["component_id"])
        if options["retry_unreadable"]:
            sboms.filter(packages_indexed=False).update(packages_indexed=None)
        component_ids = list(
            sboms.values("component_id")
            .annotate(latest=Max("created_at"))
            .order_by("-latest", "component_id")
            .values_list("component_id", flat=True)
        )

        totals: Counter[str] = Counter()
        failed = 0
        for component_id in component_ids:
            try:
                result = sync_component_packages(component_id)
            except Exception as exc:  # one bad component must not end the pass
                failed += 1
                self.stderr.write(f"component {component_id}: {type(exc).__name__}: {exc}")
                logger.exception("Could not index the packages of component %s", component_id)
                continue
            totals.update(asdict(result))

        self.stdout.write(
            self.style.SUCCESS(
                f"Indexed {totals['indexed']} artifacts ({totals['packages']} packages). "
                f"{totals['unreadable']} could not be read. Pruned {totals['pruned']}. "
                f"{failed} components failed."
            )
        )
