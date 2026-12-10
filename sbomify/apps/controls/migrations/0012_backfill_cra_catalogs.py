from django.db import migrations

# Frozen copy of ``cra_sync.FINDING_STATUS_MAP``: a migration must not import
# code that can change after it has run.
FINDING_STATUS_MAP = {
    "satisfied": "compliant",
    "not-satisfied": "not_implemented",
    "not-applicable": "not_applicable",
}

# Frozen copy of ``cra_sync.candidate_versions``.
MAX_VERSION_ATTEMPTS = 50


def candidate_versions(version):
    yield version
    yield f"{version} (assessment)"
    for n in range(2, MAX_VERSION_ATTEMPTS):
        yield f"{version} (assessment {n})"


def backfill_cra_catalogs(apps, schema_editor):
    """Mirror every existing CRA assessment onto the controls model.

    New findings are mirrored as they are saved; this covers the ones saved
    before that existed. Catalogues arrive inactive and unpublished, the same
    as a new one, so nothing reaches a trust center until the workspace
    activates the framework on its Controls tab.
    """
    CRAAssessment = apps.get_model("compliance", "CRAAssessment")
    OSCALControl = apps.get_model("compliance", "OSCALControl")
    OSCALFinding = apps.get_model("compliance", "OSCALFinding")
    ControlCatalog = apps.get_model("controls", "ControlCatalog")
    Control = apps.get_model("controls", "Control")
    ControlStatus = apps.get_model("controls", "ControlStatus")
    ControlStatusLog = apps.get_model("controls", "ControlStatusLog")

    assessments = CRAAssessment.objects.select_related("oscal_assessment_result__catalog").iterator()
    for assessment in assessments:
        result = assessment.oscal_assessment_result
        oscal_catalog = result.catalog
        catalog = ControlCatalog.objects.filter(
            team_id=assessment.team_id, source="cra", external_id=oscal_catalog.id
        ).first()
        if catalog is None:
            taken = set(
                ControlCatalog.objects.filter(team_id=assessment.team_id, name=oscal_catalog.name).values_list(
                    "version", flat=True
                )
            )
            version = next((v for v in candidate_versions(oscal_catalog.version) if v not in taken), None)
            if version is None:
                raise RuntimeError(f"No free version for CRA catalogue {oscal_catalog.name!r} in team {assessment.team_id}")
            catalog = ControlCatalog.objects.create(
                team_id=assessment.team_id,
                name=oscal_catalog.name,
                version=version,
                source="cra",
                external_id=oscal_catalog.id,
                is_active=False,
                is_published=False,
            )
        existing = set(Control.objects.filter(catalog=catalog).values_list("external_id", flat=True))
        Control.objects.bulk_create(
            [
                Control(
                    catalog=catalog,
                    group=control.group_title,
                    control_id=control.control_id,
                    title=control.title,
                    description=control.description,
                    external_id=control.id,
                    sort_order=control.sort_order,
                )
                for control in OSCALControl.objects.filter(catalog=oscal_catalog).order_by("sort_order")
                if control.id not in existing
            ],
            ignore_conflicts=True,
        )
        controls = {control.external_id: control for control in Control.objects.filter(catalog=catalog)}
        for finding in OSCALFinding.objects.filter(assessment_result=result):
            status = FINDING_STATUS_MAP.get(finding.status)
            control = controls.get(finding.control_id)
            if status is None or control is None:
                continue
            if ControlStatus.objects.filter(control=control, product_id=assessment.product_id).exists():
                continue
            ControlStatus.objects.create(
                control=control,
                product_id=assessment.product_id,
                status=status,
                notes=finding.justification or finding.notes,
            )
            ControlStatusLog.objects.create(
                control=control,
                product_id=assessment.product_id,
                old_status="",
                new_status=status,
            )


class Migration(migrations.Migration):
    dependencies = [
        ("controls", "0011_catalog_source_cra"),
        ("compliance", "0027_alter_craassessment_is_eu_established"),
    ]

    operations = [
        migrations.RunPython(backfill_cra_catalogs, migrations.RunPython.noop),
    ]
