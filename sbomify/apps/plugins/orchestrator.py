"""Assessment orchestrator for managing plugin execution.

This module provides the AssessmentOrchestrator class that handles the
lifecycle of assessment runs, including fetching SBOMs from storage,
executing plugins, and storing results.
"""

from __future__ import annotations

import importlib
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypedDict

from django.db import connection, transaction
from django.db.models import F
from django.db.models.functions import Coalesce
from django.utils import timezone

from sbomify.apps.sboms.models import SBOM
from sbomify.apps.sboms.utils import SBOMContentMissingError, SBOMDataError, get_sbom_data_bytes
from sbomify.logging import getLogger

from .models import AssessmentRun, RegisteredPlugin
from .public_assessment_utils import _is_run_passing
from .sdk.base import AssessmentPlugin, RetryLaterError, SBOMContext
from .sdk.enums import AssessmentCategory, RunReason, RunStatus, ScanMode
from .sdk.results import PluginMetadata
from .utils import compute_config_hash, compute_content_digest

if TYPE_CHECKING:
    from sbomify.apps.access_tokens.models import AccessToken
    from sbomify.apps.core.models import User

logger = getLogger(__name__)


class DependencyCheckResult(TypedDict):
    """Result of checking a single dependency group."""

    satisfied: bool
    passing_plugins: list[str]
    failed_plugins: list[str]


class DependencyStatus(TypedDict, total=False):
    """Status of plugin dependencies passed to assess().

    This TypedDict is partial (total=False). A key is present only if
    the plugin declares the corresponding dependency type in its
    dependencies configuration:

    - requires_one_of is included when the plugin defines a
      requires_one_of dependency group.
    - requires_all is included when the plugin defines a
      requires_all dependency group.
    """

    requires_one_of: DependencyCheckResult
    requires_all: DependencyCheckResult


BUILTIN_PLUGIN_MODULE_PREFIX = "sbomify.apps.plugins.builtins."


def load_plugin_class(plugin_class_path: str) -> type[AssessmentPlugin]:
    """Resolve a dotted plugin class path to its class.

    The one import path both the orchestrator and the settings API use, so
    the two can never disagree about how a registry row resolves. Raises
    ImportError/AttributeError on a broken path; callers pick their policy.
    """
    module_path, _, class_name = plugin_class_path.rpartition(".")
    if not module_path or not _is_allowed_plugin_module(module_path):
        raise ImportError(f"Plugin class path {plugin_class_path!r} is outside the allowed plugin modules")
    module = importlib.import_module(module_path)
    plugin_class = getattr(module, class_name)
    if not (isinstance(plugin_class, type) and issubclass(plugin_class, AssessmentPlugin)):
        raise AttributeError(f"{plugin_class_path!r} is not an AssessmentPlugin")
    return plugin_class


def _is_allowed_plugin_module(module_path: str) -> bool:
    """Whether ``module_path`` sits under the built-in plugins or a prefix the deployment allowed.

    A registry row's class path is editable in the Django admin, so it is checked before anything is
    imported: importing runs module-level code, and that alone must not be reachable for any module.
    """
    from django.conf import settings

    prefixes = (BUILTIN_PLUGIN_MODULE_PREFIX, *getattr(settings, "EXTRA_PLUGIN_MODULE_PREFIXES", ()))
    return any(f"{module_path}.".startswith(prefix if prefix.endswith(".") else f"{prefix}.") for prefix in prefixes)


def plugin_applies_to(metadata: PluginMetadata, bom_type: str, has_crypto_assets: bool | None) -> bool:
    """Whether the orchestrator would run a plugin against an artifact at all.

    Crypto-gated plugins skip a document upload found to hold no crypto assets.
    None (pre-field rows) still runs: unknown is not a reason to skip. An
    artifact tagged cbom always runs, because a CBOM declaring zero crypto
    assets is a generator misfire the plugin must surface as a warning.
    """
    supported = metadata.supported_bom_types
    if supported is not None and bom_type not in supported:
        return False
    return not (metadata.requires_crypto_assets and has_crypto_assets is False and bom_type != "cbom")


class PluginOrchestratorError(Exception):
    """Exception raised for orchestrator-specific errors."""

    pass


class SBOMGoneError(PluginOrchestratorError):
    """The SBOM an assessment was queued for no longer exists.

    Separated from its siblings because it is not a failure: assessments are
    queued on upload and run later, so deleting an artifact in that window is
    an ordinary race with an ordinary outcome — there is nothing left to
    assess. Every other orchestrator error is a fault worth reporting, so the
    task can only tell the two apart if the race has a type of its own.
    """


class PluginOrchestrator:
    """Framework component that manages plugin execution.

    The orchestrator handles all aspects of running assessments:
    1. Fetching SBOM from object storage to temporary file
    2. Computing config_hash from plugin configuration
    3. Calling plugin.assess() with sbom_id and file path
    4. Storing AssessmentRun record with results
    5. Cleaning up temporary files

    Example:
        >>> orchestrator = PluginOrchestrator()
        >>> run = orchestrator.run_assessment(
        ...     sbom_id="abc123",
        ...     plugin=ChecksumPlugin(),
        ...     run_reason=RunReason.ON_UPLOAD,
        ... )
        >>> print(run.status)
        'completed'
    """

    def run_assessment(
        self,
        sbom_id: str,
        plugin: AssessmentPlugin,
        run_reason: RunReason,
        triggered_by_user: User | None = None,
        triggered_by_token: AccessToken | None = None,
        existing_run_id: str | None = None,
        release_id: str | None = None,
    ) -> AssessmentRun | None:
        """Execute a plugin assessment with full lifecycle management.

        This method:
        1. Creates an AssessmentRun record in PENDING state (or reuses existing)
        2. Fetches SBOM from object storage to temporary file
        3. Computes config_hash from plugin.config
        4. Calls plugin.assess() with sbom_id and file path
        5. Updates AssessmentRun with results
        6. Cleans up temporary file

        Args:
            sbom_id: The SBOM's primary key.
            plugin: An initialized AssessmentPlugin instance.
            run_reason: Why this assessment is being triggered.
            triggered_by_user: Optional user who triggered a manual run.
            triggered_by_token: Optional API token used to trigger the run.
            existing_run_id: Optional ID of an existing AssessmentRun to reuse
                (for retries after RetryLaterError).
            release_id: Optional ID of the triggering Release. Passed to
                plugins as an informational hint via ``SBOMContext.release_id``
                (not persisted on AssessmentRun — releases are tracked via
                the ``releases`` M2M populated at run completion).

        Returns:
            The AssessmentRun record with results, or None if the SBOM's
            bom_type is not supported by the plugin (skipped).

        Raises:
            PluginOrchestratorError: If the SBOM cannot be fetched or
                other orchestration errors occur.
        """
        # Verify SBOM exists and fetch bom_type in a single query (reused later via sbom_id)
        sbom_instance_check = SBOM.objects.filter(id=sbom_id).only("id", "bom_type", "has_crypto_assets").first()
        if sbom_instance_check is None:
            raise SBOMGoneError(f"SBOM '{sbom_id}' not found - it may have been deleted")

        metadata = plugin.get_metadata()
        if not plugin_applies_to(metadata, sbom_instance_check.bom_type, sbom_instance_check.has_crypto_assets):
            logger.info(
                f"[PLUGIN] Skipping plugin '{metadata.name}' for SBOM {sbom_id}: does not apply to "
                f"bom_type '{sbom_instance_check.bom_type}' (has_crypto_assets={sbom_instance_check.has_crypto_assets})"
            )
            return None
        config_hash = compute_config_hash(plugin.config)

        # Reuse existing run if provided (for retries), otherwise create new
        if existing_run_id:
            try:
                assessment_run = AssessmentRun.objects.get(id=existing_run_id)
            except AssessmentRun.DoesNotExist:
                raise PluginOrchestratorError(f"AssessmentRun '{existing_run_id}' not found")

            # Validate that the existing run matches the current parameters
            if assessment_run.sbom_id != sbom_id:
                raise PluginOrchestratorError(
                    f"AssessmentRun '{existing_run_id}' belongs to SBOM '{assessment_run.sbom_id}', not '{sbom_id}'"
                )
            if assessment_run.plugin_name != metadata.name:
                raise PluginOrchestratorError(
                    f"AssessmentRun '{existing_run_id}' belongs to plugin '{assessment_run.plugin_name}', "
                    f"not '{metadata.name}'"
                )

            # Eager pending rows (created by ``_create_pending_assessment_run``
            # in the task layer) leave the config hash empty because the
            # plugin instance hadn't been resolved yet. Fill it in now so
            # the run carries the same auditable provenance whether it
            # came through the eager or lazy creation path.
            update_fields = []
            if not assessment_run.plugin_config_hash:
                assessment_run.plugin_config_hash = config_hash
                update_fields.append("plugin_config_hash")
            # The eager row took its version from the registry. Record the code
            # that is actually producing the result, since the page compares it
            # against the current version to mark a result out of date.
            if assessment_run.plugin_version != metadata.version:
                assessment_run.plugin_version = metadata.version
                update_fields.append("plugin_version")
            if update_fields:
                assessment_run.save(update_fields=update_fields)

            logger.info(
                f"[PLUGIN] Reusing existing run {assessment_run.id} for SBOM {sbom_id} "
                f"with plugin {metadata.name} v{metadata.version}"
            )
        else:
            # Create the AssessmentRun record in PENDING state. Under the
            # scan-once-per-SBOM model, releases are attached via the M2M
            # at run completion (see _sync_run_releases), not at creation
            # time. The ``release_id`` argument threaded through callers
            # is kept only as an informational hint for plugins via
            # ``SBOMContext.release_id`` and is not written to a FK here.
            assessment_run = AssessmentRun.objects.create(
                sbom_id=sbom_id,
                plugin_name=metadata.name,
                plugin_version=metadata.version,
                plugin_config_hash=config_hash,
                category=metadata.category.value,
                run_reason=run_reason.value,
                status=RunStatus.PENDING.value,
                triggered_by_user=triggered_by_user,
                triggered_by_token=triggered_by_token,
            )
            logger.info(
                f"[PLUGIN] Created run {assessment_run.id} for SBOM {sbom_id} "
                f"with plugin {metadata.name} v{metadata.version}"
            )

        try:
            # Update status to RUNNING
            assessment_run.status = RunStatus.RUNNING.value
            # Only set started_at on first attempt (not on retries)
            if not assessment_run.started_at:
                assessment_run.started_at = timezone.now()
                assessment_run.save(update_fields=["status", "started_at"])
            else:
                assessment_run.save(update_fields=["status"])

            # Fetch SBOM from storage
            sbom_instance, sbom_bytes = get_sbom_data_bytes(sbom_id)

            # Compute content digest for auditability
            content_digest = compute_content_digest(sbom_bytes)
            assessment_run.input_content_digest = content_digest
            assessment_run.save(update_fields=["input_content_digest"])

            # Build SBOMContext with pre-computed metadata from database
            # This allows plugins to skip redundant computations (e.g., sha256_hash)
            sbom_context = SBOMContext(
                sha256_hash=sbom_instance.sha256_hash,
                sbom_format=sbom_instance.format,
                format_version=sbom_instance.format_version,
                sbom_name=sbom_instance.name,
                sbom_version=sbom_instance.version,
                component_id=sbom_instance.component_id,
                team_id=sbom_instance.component.team_id if sbom_instance.component else None,
                bom_type=sbom_instance.bom_type,
                release_id=release_id,
                signature_blob_key=sbom_instance.signature_blob_key,
                signature_type=sbom_instance.signature_type,
                provenance_blob_key=sbom_instance.provenance_blob_key,
                rerun_requested=run_reason is RunReason.MANUAL and existing_run_id is None,
            )

            # Write to temporary file and execute plugin
            with tempfile.NamedTemporaryFile(
                mode="wb",
                suffix=".json",
                delete=True,
            ) as temp_file:
                temp_file.write(sbom_bytes)
                temp_file.flush()
                temp_path = Path(temp_file.name)

                logger.debug(f"[PLUGIN] Running plugin {metadata.name} on SBOM {sbom_id} (temp file: {temp_path})")

                # Check dependencies and pass status to plugin
                dependency_status = self._check_dependencies(sbom_id, metadata.name)

                # Execute the plugin with dependency status and context
                result = plugin.assess(sbom_id, temp_path, dependency_status, context=sbom_context)

            # Apply an uploaded VEX server-side for vulnerability scanners (OSV and
            # Dependency Track share this one path): annotate the cleared findings
            # and drop them from the severity counts. Raw findings are kept (ADR-004).
            # Best-effort: the scan result is already complete, so a VEX problem
            # (missing S3 object, transient storage error) must never fail the run.
            # The statements actually applied to the stored result. Reused for
            # the row projection further down so the rows and the blob they
            # derive from cannot be built from different sets: a VEX uploaded
            # between the two would otherwise suppress in one and not the
            # other. Stays empty unless annotation succeeded, which is what an
            # un-suppressed stored result deserves.
            #
            # Bound out here rather than inside the branch below, because the
            # branch tests the plugin RESULT's category while the projection
            # further down tests the RUN's, which comes from the plugin's
            # declared metadata. Nothing forces a plugin's returned result to
            # carry the category its metadata promised, and where they differ
            # this name would be read unbound. That raises while evaluating the
            # argument, so sync_findings_safely's own guard cannot catch it.
            applied_vex: list[dict[str, Any]] = []

            if result.category == AssessmentCategory.SECURITY:
                from sbomify.apps.vulnerability_scanning.vex import (
                    VexArtifactUnreadable,
                    annotate_findings_with_vex,
                    resolve_vex_statements_for_sbom,
                    strict_vex_reads,
                )

                component_id = assessment_run.sbom.component_id
                try:
                    if component_id:
                        with strict_vex_reads():
                            resolved = resolve_vex_statements_for_sbom(component_id, assessment_run.sbom_id)
                            annotate_findings_with_vex(result, resolved)
                            # Only claim them if they could have reached the
                            # stored result. annotate_findings_with_vex returns
                            # without touching anything when the result carries
                            # no summary, and its count cannot say so: zero is
                            # also what "ran, matched nothing" returns. Claiming
                            # them there would suppress in the rows and not in
                            # the blob they are supposed to derive from.
                            if getattr(result, "summary", None) is not None:
                                applied_vex = resolved
                except VexArtifactUnreadable:
                    # A VEX artifact exists but its object could not be read: do not
                    # silently store an under-suppressed result. Log loud and enqueue
                    # a reapply so the run self-corrects once storage recovers.
                    logger.error(
                        f"[PLUGIN] VEX artifact unreadable for run {assessment_run.id}; "
                        f"scan stored un-suppressed, scheduling reapply",
                        exc_info=True,
                    )
                    if component_id:
                        from sbomify.apps.sboms.services.sboms import schedule_vex_reapply

                        schedule_vex_reapply(component_id)
                except Exception:
                    logger.warning(
                        f"[PLUGIN] VEX annotation failed for run {assessment_run.id}; keeping the scan result",
                        exc_info=True,
                    )

            # Update AssessmentRun with results
            assessment_run.result = result.to_dict()
            assessment_run.result_schema_version = result.schema_version
            assessment_run.status = RunStatus.COMPLETED.value
            # Settled under the missing-content report lock, so a check that
            # is reading the preceding run either sees this success or settles
            # before it. Without it, this could land between that read and the
            # failure's own completed_at, and the failure would be ordered
            # after a success it never saw.
            with transaction.atomic():
                self._lock_missing_content_report(assessment_run)
                assessment_run.completed_at = timezone.now()
                assessment_run.save(
                    update_fields=[
                        "result",
                        "result_schema_version",
                        "status",
                        "completed_at",
                    ]
                )

            # Fold the run into the component's vulnerability lifecycle. The
            # stored run stays immutable (ADR-004); this is a separate index
            # over it. A failure here must not lose a scan result that already
            # succeeded, so it is logged rather than raised.
            if assessment_run.category == AssessmentCategory.SECURITY.value:
                try:
                    from sbomify.apps.plugins.lifecycle import record_run

                    record_run(assessment_run)
                except Exception:
                    logger.warning(
                        f"[PLUGIN] lifecycle update failed for run {assessment_run.id}; keeping the scan result",
                        exc_info=True,
                    )

            # Populate the releases M2M from the CURRENT ReleaseArtifact state.
            # This is the source-of-truth moment: whichever releases link to this
            # SBOM at run-completion time are the releases the result covers.
            # Security plugins have release-scoped results (DT/OSV); compliance
            # plugins are deterministic on bytes so the M2M is informational for
            # them but still populated so the UI can show "this compliance scan
            # applies to: latest, v5.0.0" without a separate query.
            self._sync_run_releases(assessment_run, sbom_id)

            # Continuous plugins (scan_mode=CONTINUOUS) may keep release-scoped
            # state outside sbomify. After the M2M is populated, call
            # sync_release_tags so such a plugin can reconcile against the final
            # release set. No built-in plugin overrides it today, and one-shot
            # plugins skip it: they keep no state outside sbomify.
            if metadata.scan_mode == ScanMode.CONTINUOUS:
                try:
                    plugin.sync_release_tags(sbom_id=sbom_id, run_id=str(assessment_run.id), release=None)
                except Exception:
                    logger.warning(
                        "[PLUGIN] sync_release_tags raised for run %s — M2M is still "
                        "populated correctly; downstream tags may be stale until next sync",
                        assessment_run.id,
                        exc_info=True,
                    )

            # Project the findings into rows, for the same reason and with the
            # same safety as the lifecycle: derived from the immutable run,
            # rebuildable, and never the reason a good scan result is lost.
            #
            # After the releases, because the projection drops the rows of
            # older runs this one supersedes, and a run supersedes another only
            # by covering all of its releases. And last, after the downstream
            # tag sync's HTTP calls: the projection locks the finding records it
            # points at until this task's transaction ends, so the shorter that
            # stretch is, the less another scan sharing a new record waits.
            if assessment_run.category == AssessmentCategory.SECURITY.value:
                from sbomify.apps.vulnerability_scanning.findings import sync_findings_safely

                sync_findings_safely(assessment_run, applied_vex, fresh=True)

            logger.info(
                f"[PLUGIN] Completed run {assessment_run.id} for SBOM {sbom_id} "
                f"with {result.summary.total_findings} findings"
            )

        except SBOMContentMissingError as e:
            # The stored document is gone, and it will still be gone on the next
            # sweep, which retries a failed run once a day indefinitely. One
            # report is worth having -- it is data loss -- so the first failure
            # is an error and each identical repeat after it is a warning.
            #
            # Nothing upstream serialises runs for one SBOM and plugin (an
            # upload, the sweep and a manual rerun can overlap), so the check
            # and the write that the next check reads are made under one lock.
            # A second worker waits here until the first has committed its
            # failure, and then sees it.
            with transaction.atomic():
                self._lock_missing_content_report(assessment_run)
                if self._previous_run_failed_with(assessment_run, str(e)):
                    logger.warning(f"[PLUGIN] SBOM content still missing for run {assessment_run.id}: {e}")
                else:
                    logger.error(f"[PLUGIN] SBOM fetch error for run {assessment_run.id}: {e}")
                self._mark_failed(assessment_run, str(e))

        except SBOMDataError as e:
            # SBOM fetch error
            logger.error(f"[PLUGIN] SBOM fetch error for run {assessment_run.id}: {e}")
            self._mark_failed(assessment_run, str(e))

        except RetryLaterError as e:
            # Re-raise with run ID attached to allow task layer to reuse the run.
            # This is expected for transient conditions (e.g., attestations not yet processed).
            logger.info(f"[PLUGIN] Transient condition for run {assessment_run.id}, will be retried by task layer")
            # Mark as pending so it can be retried
            assessment_run.status = RunStatus.PENDING.value
            assessment_run.save(update_fields=["status"])
            # Attach run ID to exception for task layer to use
            e.assessment_run_id = str(assessment_run.id)
            raise

        except Exception as e:
            # Plugin execution error
            logger.exception(f"[PLUGIN] Plugin error for run {assessment_run.id}: {e}")
            self._mark_failed(assessment_run, str(e))

        return assessment_run

    @staticmethod
    def _lock_missing_content_report(assessment_run: AssessmentRun) -> None:
        """Hold the SBOM and plugin's report lock until the current transaction ends.

        Every terminal transition takes it before stamping ``completed_at``,
        so the missing-content check's read of the preceding run and the
        order runs settle in are serialised together.
        """
        key = f"plugin-missing-content:{assessment_run.sbom_id}:{assessment_run.plugin_name}"
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", [key])

    def _previous_run_failed_with(self, assessment_run: AssessmentRun, error_message: str) -> bool:
        """Whether the run before this one, for the same SBOM and plugin,
        failed with exactly this error.

        Only the immediately preceding terminal run counts, so a success in
        between -- the object restored -- makes the next loss report again.
        "Preceding" is by when a run settled, not when it was enqueued: runs
        can overlap and finish out of order. This is the same ordering, and
        the same index, as the failure-backoff probe in ``tasks``.
        """
        previous = (
            AssessmentRun.objects.filter(sbom_id=assessment_run.sbom_id, plugin_name=assessment_run.plugin_name)
            .exclude(id=assessment_run.id)
            .exclude(status__in=[RunStatus.PENDING.value, RunStatus.RUNNING.value])
            .order_by(Coalesce("completed_at", "created_at").desc(), F("id").desc())
            .values_list("status", "error_message")
            .first()
        )
        return previous == (RunStatus.FAILED.value, error_message)

    def _mark_failed(self, assessment_run: AssessmentRun, error_message: str) -> None:
        """Mark an assessment run as failed.

        Args:
            assessment_run: The run to mark as failed.
            error_message: The error message to record.
        """
        assessment_run.status = RunStatus.FAILED.value
        assessment_run.error_message = error_message
        # Any failure resets the missing-content report just as a success
        # does, so it settles under the same lock. Advisory locks stack, so
        # the missing-content handler, which already holds it, is unaffected.
        with transaction.atomic():
            self._lock_missing_content_report(assessment_run)
            assessment_run.completed_at = timezone.now()
            assessment_run.save(update_fields=["status", "error_message", "completed_at"])

    def finalize_retry_exhausted(
        self, run_id: str, error_message: str, title: str | None = None
    ) -> AssessmentRun | None:
        """Settle a run that has burnt through every ``RetryLaterError`` slot.

        The orchestrator's ``RetryLaterError`` handler resets the run to
        ``PENDING`` so the task layer can re-queue it. When the task layer
        gives up after the configured retry budget, **the run is left
        dangling in PENDING forever** unless someone finalises it. That
        breaks downstream consumers in two ways:

        - BSI's ``requires_one_of: attestation`` query filters by
          ``status=COMPLETED``; a permanently-pending run is invisible
          to the gate, so BSI keeps reporting "No attestation plugin
          has been run for this SBOM" even though one was attempted.
        - The SBOM detail page shows the card stuck on a spinner
          forever.

        This method synthesises a minimal failing ``AssessmentResult``
        — one ``error`` finding wrapping the retry-exhausted message —
        writes it onto the run, and flips status to ``COMPLETED``. The
        run now appears in the orchestrator's ``_check_one_of`` query
        and ``_is_passing`` returns ``False`` (``error_count > 0`` is
        treated identically to ``fail_count > 0``), so the gate
        correctly reports the plugin in ``failed_plugins``.

        Concurrency: the status flip is performed via a conditional
        ``UPDATE ... WHERE status IN (pending, running)`` so a worker
        that races us to legitimate completion can't be clobbered. If
        the conditional update affects zero rows we return the latest
        row state without mutating it.

        Idempotent: if the run is already in a terminal state, no-op.
        Returns the run on success, ``None`` if the run isn't found.
        """
        # The finding renders on the compliance page, so it says what the user
        # is left with rather than how the retries were scheduled. The plugin's
        # message carries the substance; ``title`` lets it name the outcome.
        message = error_message.strip()
        if message and not message.endswith((".", "!", "?")):
            message += "."
        return self._finalize_unfinished(
            run_id,
            kind="retry-exhausted",
            title=title or "Check did not finish",
            description=f"{message} sbomify checked again several times before stopping.".lstrip(),
            error_message=f"Retry budget exhausted: {error_message}",
            last_error=error_message,
        )

    def finalize_stranded(self, run_id: str, reason: str) -> AssessmentRun | None:
        """Settle a run nothing will come back for, such as one whose delayed task was lost.

        The same write as ``finalize_retry_exhausted``, but the finding says the
        work never finished. Blaming a retry budget would be wrong: such a run
        usually never started, so it spent none.
        """
        return self._finalize_unfinished(
            run_id,
            kind="stranded",
            title="Assessment Never Completed",
            description=reason,
            error_message=reason,
            last_error=reason,
        )

    def _finalize_unfinished(
        self,
        run_id: str,
        *,
        kind: str,
        title: str,
        description: str,
        error_message: str,
        last_error: str,
    ) -> AssessmentRun | None:
        """Write a failing result onto a run that will not finish on its own.

        ``finalize_retry_exhausted`` explains why the result is a completed
        failure and how the conditional update keeps a racing worker's result.
        ``kind`` names the finding and the metadata marker.
        """
        from django.db import transaction

        marker = kind.replace("-", "_")
        try:
            run = AssessmentRun.objects.get(id=run_id)
        except AssessmentRun.DoesNotExist:
            logger.warning(f"[PLUGIN] finalize {kind}: run {run_id} not found")
            return None

        if run.status not in (RunStatus.PENDING.value, RunStatus.RUNNING.value):
            # Already terminal — keep what's there.
            return run

        now = timezone.now()
        # ``schema_version`` mirrors ``AssessmentResult.to_dict()`` (sdk/results.py)
        # so settled payloads share the same on-disk shape as plugin-emitted
        # ones — consumers that key off ``result["schema_version"]`` keep working.
        synthesized_result = {
            "schema_version": "1.0",
            "plugin_name": run.plugin_name,
            "plugin_version": run.plugin_version,
            "category": run.category,
            "assessed_at": now.isoformat(),
            "summary": {
                "total_findings": 1,
                "pass_count": 0,  # nosec B105
                "fail_count": 0,
                "warning_count": 0,
                "error_count": 1,
            },
            "findings": [
                {
                    "id": f"{run.plugin_name}:{kind}",
                    "title": title,
                    "description": description,
                    "status": "error",
                    "severity": "high",
                    "metadata": {marker: True, "last_error": last_error},
                }
            ],
            "metadata": {marker: True},
        }

        with transaction.atomic():
            # Settled under the missing-content report lock like every other
            # terminal transition, with ``completed_at`` stamped only once the
            # lock is held. Otherwise this could land between a missing-content
            # check's read of the preceding run and that failure's own
            # completed_at, ordering the failure after a run it never saw.
            #
            # The row is locked first, and the report lock only once it is
            # held. A worker still on this run holds the row from its RUNNING
            # save until its task transaction ends, and takes the report lock
            # inside that; taking them here in the other order would deadlock
            # against it. Waiting on the row instead lets the worker settle,
            # and the filter below then finds nothing left to finalise.
            locked = (
                AssessmentRun.objects.select_for_update()
                .filter(id=run_id, status__in=(RunStatus.PENDING.value, RunStatus.RUNNING.value))
                .values_list("id", flat=True)
                .first()
            )
            if locked is not None:
                self._lock_missing_content_report(run)
            now = timezone.now()
            synthesized_result["assessed_at"] = now.isoformat()
            # update() skips the save() that fills the result columns, and
            # readers that never load the blob go by those columns alone.
            updated = AssessmentRun.objects.filter(
                id=run_id,
                status__in=(RunStatus.PENDING.value, RunStatus.RUNNING.value),
            ).update(
                status=RunStatus.COMPLETED.value,
                result=synthesized_result,
                result_summary=synthesized_result["summary"],
                result_skipped=None,
                result_schema_version="1.0",
                error_message=error_message,
                completed_at=now,
            )
            if updated == 0:
                # Another worker finished the run between the read and the
                # update. Re-fetch and return the canonical row — never
                # overwrite legitimate result data.
                run.refresh_from_db()
                logger.info(
                    f"[PLUGIN] finalize {kind}: run {run_id} was finalised by another path "
                    f"(status={run.status}); leaving its result in place"
                )
                return run

            run.refresh_from_db()
            # Populate the AssessmentRun↔Release M2M from the current ReleaseArtifact
            # state so settled runs surface against the correct releases —
            # same contract as a normal completion.
            self._sync_run_releases(run, str(run.sbom_id))

        # A settled security run is the newest completed run now, so readers
        # resolve to it: project it like a normal completion, which also demotes
        # and drops the rows of the runs it supersedes. Otherwise the previous
        # run's rows stay current while every reader has moved past them. No
        # VEX to resolve: the synthesised result is an operational finding,
        # which projects no rows whatever the statements say.
        if run.category == AssessmentCategory.SECURITY.value:
            from sbomify.apps.vulnerability_scanning.findings import sync_findings_safely

            sync_findings_safely(run, [], fresh=True)

        logger.info(f"[PLUGIN] finalize {kind}: marked run {run_id} as COMPLETED with {kind} finding")

        # ``QuerySet.update()`` bypasses Django's ``post_save`` signals, so
        # the dependent-trigger receiver in ``plugins.signals`` doesn't run
        # automatically here. Invoke the same helper directly so dependents
        # (e.g. BSI's attestation gate) refresh after a settled
        # completion the same way they would after a normal completion.
        try:
            from .signals import enqueue_dependents_for_completion

            enqueue_dependents_for_completion(run)
        except Exception:  # noqa: BLE001
            logger.warning(
                f"[PLUGIN] finalize {kind}: dependent-trigger cascade failed for run {run_id}",
                exc_info=True,
            )

        return run

    def _sync_run_releases(self, assessment_run: AssessmentRun, sbom_id: str) -> None:
        """Populate AssessmentRun.releases M2M from current ReleaseArtifact state.

        Called at run completion. Reads the set of Release IDs currently linked
        to this SBOM via ReleaseArtifact, and inserts a row in
        AssessmentRunRelease for each. Idempotent via unique_together.

        Race note (see user-decided Option A): if a ReleaseArtifact is created
        while this scan is still running, the completion step picks up the new
        release naturally because we read the current state here. The
        release-association signal handler sees an in-progress run and no-ops,
        relying on this completion step to populate the M2M correctly.
        """
        from sbomify.apps.core.models import ReleaseArtifact

        from .models import AssessmentRunRelease

        # Filter to same-team releases only (defense-in-depth against admin-created
        # cross-team ReleaseArtifact rows that bypass the API-layer team check).
        sbom_team_id = assessment_run.sbom.component.team_id
        release_ids = list(
            ReleaseArtifact.objects.filter(
                sbom_id=sbom_id,
                release__product__team_id=sbom_team_id,
            )
            .values_list("release_id", flat=True)
            .distinct()
        )
        if not release_ids:
            return
        AssessmentRunRelease.objects.bulk_create(
            [AssessmentRunRelease(assessment_run=assessment_run, release_id=rid) for rid in release_ids],
            ignore_conflicts=True,
        )

    def _check_dependencies(self, sbom_id: str, plugin_name: str) -> dict[str, Any] | None:
        """Check dependency status for a plugin.

        This method checks the plugin's declared dependencies and returns
        a status dict that can be passed to the plugin's assess() method.
        Plugins can use this to report dependency status without directly
        querying the database (per ADR-003).

        Args:
            sbom_id: The SBOM's primary key.
            plugin_name: The plugin identifier.

        Returns:
            dependency_status dict to pass to plugin.assess(), or None if
            the plugin has no dependencies.
        """
        try:
            registered = RegisteredPlugin.objects.get(name=plugin_name)
        except RegisteredPlugin.DoesNotExist:
            logger.warning(f"[PLUGIN] Plugin '{plugin_name}' not found in registry")
            return None

        dependencies = registered.dependencies or {}

        if not dependencies:
            return None

        dependency_status: dict[str, Any] = {}

        # Check requires_one_of (OR logic - at least one must pass)
        if "requires_one_of" in dependencies:
            dependency_status["requires_one_of"] = self._check_one_of(sbom_id, dependencies["requires_one_of"])

        # Check requires_all (AND logic - all must pass)
        if "requires_all" in dependencies:
            dependency_status["requires_all"] = self._check_all_of(sbom_id, dependencies["requires_all"])

        return dependency_status if dependency_status else None

    def _check_one_of(self, sbom_id: str, deps: list[dict[str, str]]) -> DependencyCheckResult:
        """Check if at least one dependency is satisfied (OR logic).

        Args:
            sbom_id: The SBOM's primary key.
            deps: List of dependency specs ({"type": "category|plugin", "value": "..."}).

        Returns:
            Status dict with satisfied, passing_plugins, and failed_plugins.
        """
        passing: list[str] = []
        failed: list[str] = []

        for dep in deps:
            dep_type = dep.get("type")
            dep_value = dep.get("value")

            if dep_type == "category":
                # Find any passing plugin in this category
                runs = AssessmentRun.objects.filter(
                    sbom_id=sbom_id,
                    category=dep_value,
                    status=RunStatus.COMPLETED.value,
                ).only("plugin_name", "category", "status", "result")
                for run in runs:
                    if self._is_passing(run):
                        passing.append(run.plugin_name)
                    else:
                        failed.append(run.plugin_name)

            elif dep_type == "plugin":
                # Check specific plugin
                single_run = (
                    AssessmentRun.objects.filter(
                        sbom_id=sbom_id,
                        plugin_name=dep_value,
                        status=RunStatus.COMPLETED.value,
                    )
                    .only("plugin_name", "category", "status", "result")
                    .order_by("-created_at")
                    .first()
                )

                if single_run:
                    if self._is_passing(single_run):
                        passing.append(single_run.plugin_name)
                    else:
                        failed.append(single_run.plugin_name)

        return {
            "satisfied": len(passing) > 0,
            "passing_plugins": list(set(passing)),
            "failed_plugins": list(set(failed)),
        }

    def _check_all_of(self, sbom_id: str, deps: list[dict[str, str]]) -> DependencyCheckResult:
        """Check if all dependencies are satisfied (AND logic).

        Args:
            sbom_id: The SBOM's primary key.
            deps: List of dependency specs ({"type": "category|plugin", "value": "..."}).

        Returns:
            Status dict with satisfied, passing_plugins, and failed_plugins.
        """
        passing: list[str] = []
        failed: list[str] = []
        all_satisfied = True

        for dep in deps:
            dep_type = dep.get("type")
            dep_value = dep.get("value")
            dep_satisfied = False

            if dep_type == "category":
                # At least one plugin in this category must pass
                runs = AssessmentRun.objects.filter(
                    sbom_id=sbom_id,
                    category=dep_value,
                    status=RunStatus.COMPLETED.value,
                ).only("plugin_name", "category", "status", "result")
                for run in runs:
                    if self._is_passing(run):
                        passing.append(run.plugin_name)
                        dep_satisfied = True
                    else:
                        failed.append(run.plugin_name)

            elif dep_type == "plugin":
                # Specific plugin must pass
                single_run = (
                    AssessmentRun.objects.filter(
                        sbom_id=sbom_id,
                        plugin_name=dep_value,
                        status=RunStatus.COMPLETED.value,
                    )
                    .only("plugin_name", "category", "status", "result")
                    .order_by("-created_at")
                    .first()
                )

                if single_run:
                    if self._is_passing(single_run):
                        passing.append(single_run.plugin_name)
                        dep_satisfied = True
                    else:
                        failed.append(single_run.plugin_name)

            if not dep_satisfied:
                all_satisfied = False

        return {
            "satisfied": all_satisfied,
            "passing_plugins": list(set(passing)),
            "failed_plugins": list(set(failed)),
        }

    # The gate, control promotion and the public badge share one judgement.
    _is_passing = staticmethod(_is_run_passing)

    def get_plugin_instance(
        self,
        plugin_name: str,
        config: dict[str, Any] | None = None,
    ) -> AssessmentPlugin:
        """Load and instantiate a plugin by name.

        Looks up the plugin in RegisteredPlugin and dynamically imports it.

        Args:
            plugin_name: The plugin identifier.
            config: Optional configuration to pass to the plugin.

        Returns:
            An initialized AssessmentPlugin instance.

        Raises:
            PluginOrchestratorError: If the plugin is not found or disabled.
        """
        try:
            registered = RegisteredPlugin.objects.get(name=plugin_name)
        except RegisteredPlugin.DoesNotExist:
            raise PluginOrchestratorError(f"Plugin '{plugin_name}' is not registered")

        if not registered.is_enabled:
            raise PluginOrchestratorError(f"Plugin '{plugin_name}' is disabled")

        # Merge default config with provided config
        merged_config = {**registered.default_config, **(config or {})}

        # Import and instantiate the plugin class
        try:
            instance: AssessmentPlugin = load_plugin_class(registered.plugin_class_path)(config=merged_config)
            return instance
        except (ImportError, AttributeError) as e:
            raise PluginOrchestratorError(
                f"Failed to load plugin '{plugin_name}' from '{registered.plugin_class_path}': {e}"
            )

    def run_assessment_by_name(
        self,
        sbom_id: str,
        plugin_name: str,
        run_reason: RunReason,
        config: dict[str, Any] | None = None,
        triggered_by_user: User | None = None,
        triggered_by_token: AccessToken | None = None,
        existing_run_id: str | None = None,
        release_id: str | None = None,
    ) -> AssessmentRun | None:
        """Run an assessment by plugin name.

        Convenience method that loads the plugin by name and runs the assessment.

        Args:
            sbom_id: The SBOM's primary key.
            plugin_name: The plugin identifier to run.
            run_reason: Why this assessment is being triggered.
            config: Optional configuration overrides for the plugin.
            triggered_by_user: Optional user who triggered a manual run.
            triggered_by_token: Optional API token used to trigger the run.
            existing_run_id: Optional ID of an existing AssessmentRun to reuse
                (for retries after RetryLaterError).
            release_id: Optional ID of the Release this assessment targets.
                See :py:meth:`run_assessment` for details.

        Returns:
            The AssessmentRun record with results, or None if skipped
            due to unsupported bom_type.
        """
        plugin = self.get_plugin_instance(plugin_name, config)
        return self.run_assessment(
            sbom_id=sbom_id,
            plugin=plugin,
            run_reason=run_reason,
            triggered_by_user=triggered_by_user,
            triggered_by_token=triggered_by_token,
            existing_run_id=existing_run_id,
            release_id=release_id,
        )
