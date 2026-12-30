"""Django app configuration for the plugins framework."""

import logging
from typing import Any

from django.apps import AppConfig

logger = logging.getLogger(__name__)


class PluginsConfig(AppConfig):
    """Configuration for the plugins app."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "sbomify.apps.plugins"
    label = "plugins"

    def ready(self) -> None:
        """Connect to post_migrate signal to register built-in plugins."""
        from django.db.models.signals import post_migrate

        post_migrate.connect(self._on_post_migrate, sender=self)

        # Import signals to register them
        from . import signals  # noqa: F401

    def _on_post_migrate(self, **kwargs: Any) -> None:
        """Register built-in plugins after migrations complete."""
        self._register_builtin_plugins()

    def _register_builtin_plugins(self) -> None:
        """Register all built-in plugins.

        Each plugin is registered in its own atomic block so that a failure in
        one (e.g. a missing column before a migration is applied) does not
        prevent the remaining plugins from being registered.
        """
        from django.db import transaction
        from django.db.utils import OperationalError, ProgrammingError

        # The registry's version is what a stored run is compared against to tell
        # whether its result is out of date, so it must come from the class.
        from .builtins.bsi import BSICompliancePlugin
        from .builtins.cisa_2025 import CISA2025MinimumElementsPlugin
        from .builtins.cisa_2026 import CISAMinimumElementsPlugin
        from .builtins.fda_medical_device_cybersecurity import FDAMedicalDevicePlugin
        from .builtins.ntia import NTIAMinimumElementsPlugin
        from .builtins.openchain_telco import OpenChainTelcoPlugin
        from .builtins.verification import SBOMVerificationPlugin
        from .models import RegisteredPlugin

        def _is_missing_schema_error(exc: BaseException) -> bool:
            """Detect 'missing table/column' errors to avoid masking real bugs."""
            message = str(exc).lower()
            missing_indicators = (
                "no such table",
                "no such column",
                "does not exist",
                "undefined table",
                "undefined column",
            )
            return any(indicator in message for indicator in missing_indicators)

        registered_builtin_names: set[str] = set()

        # The operator changes these in the admin, and every migrate comes through here, so they are set
        # only when a plugin is first registered. A new value here reaches existing installs only through
        # a data migration.
        operator_owned = {"is_enabled", "is_beta", "default_config"}

        def _register(name: str, defaults: dict[str, Any]) -> None:
            if defaults.get("is_builtin"):
                registered_builtin_names.add(name)
            try:
                with transaction.atomic():
                    # Back in the code after a rollback. The class path tells it from one the operator disabled.
                    RegisteredPlugin.objects.filter(name=name, plugin_class_path="").update(is_enabled=True)
                    RegisteredPlugin.objects.update_or_create(
                        name=name,
                        defaults={field: value for field, value in defaults.items() if field not in operator_owned},
                        create_defaults=defaults,
                    )
            except OperationalError as e:
                logger.debug("Could not register plugin '%s' (table/column may not exist yet): %s", name, e)
            except ProgrammingError as e:
                if _is_missing_schema_error(e):
                    logger.debug("Could not register plugin '%s' (table/column may not exist yet): %s", name, e)
                else:
                    logger.exception("Unexpected error while registering plugin '%s'", name)
                    raise

        # NTIA Minimum Elements 2021 Plugin
        _register(
            "ntia-minimum-elements-2021",
            {
                "display_name": "NTIA Minimum Elements (2021)",
                "description": (
                    "Validates SBOMs against the NTIA Minimum Elements for a Software Bill "
                    "of Materials as defined in the July 2021 report. Checks for: Supplier Name, "
                    "Component Name, Version, Unique Identifiers, Dependency Relationship, "
                    "SBOM Author, and Timestamp."
                ),
                "category": "compliance",
                "version": NTIAMinimumElementsPlugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.ntia.NTIAMinimumElementsPlugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
            },
        )

        # CISA 2026 Minimum Elements Plugin
        _register(
            "cisa-minimum-elements-2026",
            {
                "display_name": "CISA Minimum Elements (2026)",
                "description": (
                    "Scores SBOMs against the 2026 Minimum Elements for a Software Bill of "
                    "Materials, published by CISA with the NSA, the FBI and fifteen "
                    "international partners, which replaced the 2021 NTIA elements. Checks "
                    "the seventeen data fields: nine about the document, including its "
                    "author, signature, format, generation context, tool and version, and "
                    "eight about each component, including producer, identifiers, hash "
                    "value and algorithm, license and dependencies. Where the standard "
                    "allows an author to state that a value is unknown, saying so reads as "
                    "a warning rather than a miss."
                ),
                "category": "compliance",
                "version": CISAMinimumElementsPlugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.cisa_2026.CISAMinimumElementsPlugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
            },
        )

        # CISA 2025 Minimum Elements Plugin. Superseded by the 2026 elements
        # above, and kept because a contract or a regulation can name this
        # version of the standard.
        _register(
            "cisa-minimum-elements-2025",
            {
                "display_name": "CISA Minimum Elements (2025 Draft)",
                "description": (
                    "Scores SBOMs against the August 2025 public comment draft of the CISA "
                    "Minimum Elements, which the 2026 elements have since replaced. Checks "
                    "the eleven data fields: SBOM author, software producer, component name "
                    "and version, software identifiers, hash, license, dependencies, tool "
                    "name, timestamp and generation context. Use this where an agreement "
                    "asks for the 2025 elements by name; otherwise use the 2026 plugin."
                ),
                "category": "compliance",
                "version": CISA2025MinimumElementsPlugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.cisa_2025.CISA2025MinimumElementsPlugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
            },
        )

        # OpenChain Telco SBOM Guide v1.1 Plugin
        _register(
            "openchain-telco-1.1",
            {
                "display_name": "OpenChain Telco SBOM Guide v1.1",
                "description": (
                    "Checks SBOMs against the OpenChain Telco SBOM Guide v1.1, which telco "
                    "and regulated buyers ask for by name. The Guide mandates SPDX 2.2 or 2.3, "
                    "so a CycloneDX document cannot conform. Covers the required document and "
                    "package elements, the recommended package hash and PURL, the DESCRIBES and "
                    "CONTAINS relationships, and the build information including the CISA SBOM Type."
                ),
                "category": "compliance",
                "version": OpenChainTelcoPlugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.openchain_telco.OpenChainTelcoPlugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
            },
        )

        # FDA Medical Device Cybersecurity 2025 Plugin
        _register(
            "fda-medical-device-2025",
            {
                "display_name": "FDA Medical Device Cybersecurity (2025)",
                "description": (
                    "Validates SBOMs against FDA guidance 'Cybersecurity in Medical Devices: "
                    "Quality System Considerations and Content of Premarket Submissions' (June 2025). "
                    "Checks for all NTIA minimum elements plus CLE (Component Lifecycle Enumeration) "
                    "data including software support status and end-of-support dates for each component."
                ),
                "category": "compliance",
                "version": FDAMedicalDevicePlugin.VERSION,
                "plugin_class_path": (
                    "sbomify.apps.plugins.builtins.fda_medical_device_cybersecurity.FDAMedicalDevicePlugin"
                ),
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
            },
        )

        # BSI TR-03183-2 v2.1 SBOM Compliance Plugin (EU Cyber Resilience Act)
        _register(
            "bsi-tr03183-v2.1-compliance",
            {
                "display_name": "BSI TR-03183-2 v2.1 (EU CRA SBOM)",
                "description": (
                    "Validates SBOMs against BSI Technical Guideline TR-03183-2 v2.1.0 - the "
                    "authoritative technical standard for EU Cyber Resilience Act SBOM compliance. "
                    "Requires CycloneDX 1.6+ or SPDX 3.0.1+. Checks for: SBOM Creator, Timestamp, "
                    "Component Creator, Component Name/Version, Filename, Dependencies with Completeness, "
                    "Distribution Licenses (SPDX), SHA-512 Hash, Executable/Archive/Structured Properties. "
                    "For digital signature requirements, use in combination with attestation plugins."
                ),
                "category": "compliance",
                "version": BSICompliancePlugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.bsi.BSICompliancePlugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
                "dependencies": {
                    "requires_one_of": [
                        {"type": "category", "value": "attestation"},
                    ],
                },
            },
        )

        # SBOM Verification Plugin — unified attestation check covering both
        # sbomify-stored signatures/provenance AND GitHub-published Sigstore
        # attestations (formerly the separate ``github-attestation`` plugin).
        _register(
            "sbom-verification",
            {
                "display_name": "SBOM Verification",
                "description": (
                    "Unified SBOM attestation verification. Recomputes SHA-256 digest, "
                    "validates Cosign/Sigstore bundle signatures, confirms provenance "
                    "subject digests match the SBOM hash, and when the SBOM declares a "
                    "GitHub VCS link, fetches the GitHub-published attestation bundle and "
                    "verifies it via cosign. Passes when at least one cryptographic source "
                    "verifies the SBOM."
                ),
                "category": "attestation",
                "version": SBOMVerificationPlugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.verification.SBOMVerificationPlugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {
                    "certificate_oidc_issuer": "https://token.actions.githubusercontent.com",
                    "timeout": 60,
                },
            },
        )

        # OSV Vulnerability Scanner Plugin
        from .builtins.osv import OSVPlugin

        _register(
            "osv",
            {
                "display_name": "OSV Vulnerability Scanner",
                "description": (
                    "Scans SBOMs for known vulnerabilities using the OSV (Open Source "
                    "Vulnerabilities) database via the osv-scanner binary. Supports both "
                    "CycloneDX and SPDX formats. Returns vulnerability findings with "
                    "severity levels, CVSS scores, references, and affected component details."
                ),
                "category": "security",
                "version": OSVPlugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.osv.OSVPlugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {
                    "timeout": OSVPlugin.DEFAULT_TIMEOUT,
                    "scanner_path": OSVPlugin.DEFAULT_SCANNER_PATH,
                },
            },
        )

        # Dependency Track Vulnerability Scanner Plugin
        from .builtins.dependency_track import DependencyTrackPlugin

        _register(
            "dependency-track",
            {
                "display_name": "Dependency Track",
                "description": (
                    "Scans CycloneDX SBOMs for vulnerabilities using Dependency Track. "
                    "Uploads SBOMs to a DT server for comprehensive vulnerability analysis "
                    "including CVSS scores, component-level findings, and continuous monitoring. "
                    "Available for Business and Enterprise plans only. "
                    "Does not support SPDX format."
                ),
                "category": "security",
                "version": DependencyTrackPlugin.VERSION,
                "plugin_class_path": ("sbomify.apps.plugins.builtins.dependency_track.DependencyTrackPlugin"),
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
                "config_schema": [
                    {
                        "key": "dt_server_id",
                        "label": "Dependency Track Server",
                        "type": "select",
                        "required": False,
                        "help_text": "Select a Dependency Track server. Leave blank to use the default.",
                        "choices_source": "dt_servers",
                        "hide_if_no_choices": True,
                    },
                    # Set over the API by a workspace that triages in its own server.
                    {"key": "sync_triage_vex", "type": "boolean", "hidden": True},
                ],
            },
        )

        # PQC Readiness Plugin (post-quantum classification of CBOM crypto assets)
        from .builtins.pqc import PqcReadinessPlugin

        _register(
            "pqc-readiness",
            {
                "display_name": "Post-Quantum Readiness",
                "description": (
                    "Classifies the cryptographic assets in a CycloneDX CBOM for post-quantum "
                    "readiness. Each algorithm is graded quantum-safe, quantum-vulnerable, or "
                    "needs-review against NIST guidance (FIPS 203/204/205, NIST IR 8547, NSA "
                    "CNSA 2.0). Applies only to CBOM artifacts (bom_type 'cbom')."
                ),
                "category": "compliance",
                "version": PqcReadinessPlugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.pqc.PqcReadinessPlugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
            },
        )

        # SP 800-131A Transitions Plugin (legacy-algorithm compliance for crypto assets)
        from .builtins.sp800_131a import Sp800131aPlugin

        _register(
            "nist-sp800-131a",
            {
                "display_name": "Legacy Algorithm Transitions (SP 800-131A)",
                "description": (
                    "Checks the cryptographic assets in a CycloneDX document against the NIST "
                    "SP 800-131A transition schedule. Disallowed algorithms (DES, RC4, MD5, "
                    "sub-2048-bit RSA, DSA and SHA-1 signature generation) fail; deprecated "
                    "ones (SHA-1, SHA-224, 112-bit strength) warn with their 2030 sunset."
                ),
                "category": "compliance",
                "version": Sp800131aPlugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.sp800_131a.Sp800131aPlugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
            },
        )

        # BSI TR-02102 Plugin (crypto mechanisms and key lengths)
        from .builtins.bsi_tr02102 import BsiTr02102Plugin

        _register(
            "bsi-tr02102",
            {
                "display_name": "Crypto Mechanisms (BSI TR-02102)",
                "description": (
                    "Grades cryptographic assets against BSI TR-02102 recommendations: 3000-bit "
                    "floor for RSA/DH/DSA, 250-bit floor for elliptic curves, block-cipher mode "
                    "checks, and the TR-02102-2 TLS version ladder. Complements the BSI TR-03183 "
                    "document check."
                ),
                "category": "compliance",
                "version": BsiTr02102Plugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.bsi_tr02102.BsiTr02102Plugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
            },
        )

        # Certificate Lifecycle Plugin (expiry and validity-window findings)
        from .builtins.cert_lifecycle import CertificateLifecyclePlugin

        _register(
            "certificate-lifecycle",
            {
                "display_name": "Certificate Lifecycle",
                "description": (
                    "Per-certificate findings for the certificates declared in a CycloneDX "
                    "document: expired certificates fail, certificates inside the 90-day renewal "
                    "window or beyond the 398-day CA/Browser Forum validity ceiling warn."
                ),
                "category": "compliance",
                "version": CertificateLifecyclePlugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.cert_lifecycle.CertificateLifecyclePlugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
            },
        )

        # CNSA 2.0 Plugin (NSS algorithm-suite compliance)
        from .builtins.cnsa2 import Cnsa2Plugin

        _register(
            "cnsa-2.0",
            {
                "display_name": "CNSA 2.0 Compliance",
                "description": (
                    "Grades cryptographic assets against the NSA CNSA 2.0 suite (AES-256, "
                    "SHA-384/512, ML-KEM-1024, ML-DSA-87, LMS/XMSS). CNSA 1.0 holdovers warn "
                    "with the transition deadline; algorithms outside the suite fail. Intended "
                    "for National Security System suppliers."
                ),
                "category": "compliance",
                "version": Cnsa2Plugin.VERSION,
                "plugin_class_path": "sbomify.apps.plugins.builtins.cnsa2.Cnsa2Plugin",
                "is_enabled": True,
                "is_beta": True,
                "is_builtin": True,
                "default_config": {},
            },
        )

        # Reconcile: disable builtin plugins no longer in codebase. One the operator had already disabled
        # keeps its class path, so it stays off if it comes back.
        if not registered_builtin_names:
            return
        try:
            with transaction.atomic():
                count = (
                    RegisteredPlugin.objects.filter(is_builtin=True, is_enabled=True)
                    .exclude(name__in=registered_builtin_names)
                    .update(is_enabled=False, plugin_class_path="")
                )
                if count:
                    logger.info("Disabled %d orphaned builtin plugin(s)", count)
        except OperationalError as e:
            logger.debug("Could not reconcile builtin plugins (table may not exist yet): %s", e)
        except ProgrammingError as e:
            if _is_missing_schema_error(e):
                logger.debug("Could not reconcile builtin plugins (table may not exist yet): %s", e)
            else:
                logger.exception("Unexpected error during builtin plugin reconciliation")
                raise
