"""OSV vulnerability scanning plugin.

This plugin wraps the OSV scanner binary to scan SBOMs for known
vulnerabilities using the OSV (Open Source Vulnerabilities) database.

It supports both CycloneDX and SPDX SBOM formats. The scanner binary
requires files with the correct suffix (.cdx.json or .spdx.json) for
format detection, so the plugin creates a correctly-suffixed temporary
copy when needed.

Reference:
    - OSV: https://osv.dev/
    - osv-scanner: https://github.com/google/osv-scanner
"""

import json
import math
import os
import re
import shutil
import subprocess
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from sbomify.apps.plugins.sdk.base import AssessmentPlugin, SBOMContext
from sbomify.apps.plugins.sdk.enums import AssessmentCategory
from sbomify.apps.plugins.sdk.results import (
    AssessmentResult,
    AssessmentSummary,
    Finding,
    PluginMetadata,
)
from sbomify.apps.sboms.conversion import (
    CYCLONEDX_1_6,
    ConversionFailed,
    to_cyclonedx,
)
from sbomify.apps.vulnerability_scanning.vex_formats import pkg_from_purl
from sbomify.logging import getLogger

logger = getLogger(__name__)

# Ceiling on how much captured stderr reaches a log line. Generous enough that
# a real scanner failure fits whole, bounded so a scanner looping on per-package
# warnings cannot emit a megabyte-wide record.
_STDERR_LOG_LIMIT = 2000

# How much of that budget the head keeps when the output is longer. A panic
# message, a usage error and an early TLS failure all announce themselves in
# the first line or two; the tail gets the rest because a scanner that dies
# part way through has usually said why just before it stopped.
_STDERR_HEAD_CHARS = 600


def _collapse_for_log(text: str) -> str:
    """Fold multi-line captured output into a single log-safe line.

    The log pipeline splits records on newlines, so a multi-line stderr arrives
    as one line per line and only the first survives as part of the message
    that names it. osv-scanner opens with a progress line, which is how a
    failed scan came through staging as

        [OSV] Scanner returned code 127: Starting filesystem walk for root: /

    — the exit code preserved and the reason for it discarded.

    Truncation keeps both ends. Keeping only the tail was the first attempt,
    on the reasoning that a scanner says why it died in its last few lines —
    true for a lockfile or network error, false for the case that matters most:
    a Go panic puts its message on line one and then ten kilobytes of goroutine
    stack after it, so a tail-only cut discarded the cause and kept the frames.
    Since this helper is the only route stderr takes to the logs, whatever it
    drops is not written anywhere.
    """
    joined = " | ".join(line.strip() for line in (text or "").splitlines() if line.strip())
    if len(joined) <= _STDERR_LOG_LIMIT:
        return joined
    head = joined[:_STDERR_HEAD_CHARS]
    tail = joined[-(_STDERR_LOG_LIMIT - _STDERR_HEAD_CHARS) :]
    return f"{head} ...[{len(joined) - _STDERR_LOG_LIMIT} chars omitted]... {tail}"


# What the parsers osv-scanner embeds say when the document's spec version is
# newer than they know. CycloneDX's is the first line; SPDX phrases it as an
# unsupported version. Both arrive as the same generic extraction failure, so
# the wording is the only thing that separates them from a corrupt document.
_UNSUPPORTED_SPEC_VERSION_PHRASES = (
    "invalid specification version",
    "unsupported specversion",
    "unsupported spec version",
    "unsupported spdx version",
)


#: How Go names a release, past the "go": 1.22.3, 1.20, 1.24rc1. A toolchain can add text of its own after it.
_GO_RELEASE = re.compile(r"([0-9]+)[.]([0-9]+)(?:[.]([0-9]+))?(?:(beta|rc)([0-9]+))?")

#: How many ways of writing one Go version get their own copy of its findings. An SBOM writes one or two.
#: Without a limit, a small document of invented suffixes grows into millions of findings.
_MAX_GO_SPELLINGS = 10


def _go_stdlib_version(purl: Any) -> str | None:
    """The version in a Go standard library purl, empty when it has none. None for any other package."""
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    purl_type, name, version = pkg_from_purl(purl)
    return (version or "") if (purl_type, name) == ("golang", "stdlib") else None


def _normalize_go_stdlib(data: bytes) -> tuple[bytes, dict[str, list[str]]]:
    """Write the Go standard library's version the way OSV orders it, in the scanner's copy only.

    OSV answers a version it cannot order, as ``go1.27.5``, with every advisory the package has.
    Dropping the ``go`` is not always enough: osv-scanner reads a bare 1.20 as the last 1.20 patch,
    which hides what the patches fixed, and OSV reads ``1.22.3-X:boringcrypto`` as a pre-release,
    older than 1.22.3.

    Also returns, for each version the scanner will report, how the SBOM wrote it.
    """
    try:
        bom = json.loads(data)
    except (ValueError, RecursionError):
        return data, {}
    if not isinstance(bom, dict):
        return data, {}
    changed = False
    spellings: dict[str, list[str]] = {}

    def orderable(read: Any, other: Any) -> str | None:
        """What to put in place of ``read``, the version the scanner takes unless it is empty. None to leave it."""
        nonlocal changed
        given = [version for version in (read, other) if isinstance(version, str) and version]
        if not given:
            return None
        names = {re.sub(r"^go(?=[0-9])", "", version) for version in given}
        # Only a Go release name is rewritten, and only when the SBOM's two versions do not disagree.
        release = _GO_RELEASE.match(min(names)) if len(names) == 1 and names != set(given) else None
        version = given[0]
        if release:
            major, minor, patch, stage, number = release.groups()
            version = f"{major}.{minor}.{patch or 0}" + (f"-{stage}.{number}" if stage else "")
        written = spellings.setdefault(version, [])
        # One past the limit is kept, which is how the reader knows it was passed.
        if len(written) <= _MAX_GO_SPELLINGS and given[0] not in written:
            written.append(given[0])
        if version == given[0]:
            return None
        changed = True
        return version

    components = bom.get("components") if bom.get("bomFormat") == "CycloneDX" else None
    pending = components.copy() if isinstance(components, list) else []
    while pending:
        component = pending.pop()
        if not isinstance(component, dict):
            continue
        children = component.get("components")
        if isinstance(children, list):
            pending.extend(children)
        in_purl = _go_stdlib_version(component.get("purl"))
        if in_purl is not None and (version := orderable(component.get("version"), in_purl)):
            component["version"] = version

    packages = bom.get("packages") if "spdxVersion" in bom else None
    for package in packages if isinstance(packages, list) else []:
        refs = package.get("externalRefs") if isinstance(package, dict) else None
        for ref in refs if isinstance(refs, list) else []:
            in_purl = _go_stdlib_version(ref.get("referenceLocator")) if isinstance(ref, dict) else None
            # The other way round from CycloneDX: the scanner takes the purl's version first.
            if in_purl is not None and (version := orderable(in_purl, package.get("versionInfo"))):
                ref["referenceLocator"] = f"pkg:golang/stdlib@{version}"
    return (json.dumps(bom).encode() if changed else data), spellings


def _as_the_sbom_wrote_them(findings: list[Finding], spellings: dict[str, list[str]]) -> list[Finding]:
    """Findings on the Go standard library under the SBOM's own version.

    Recorded VEX rulings name that version, and Dependency-Track's findings carry it, so one
    package would otherwise read as two. The scanner folds components that now share a version
    into one package, so each spelling gets its own copy. Past the limit there is one copy, under
    the version the scanner reported.
    """
    restored: list[Finding] = []
    for finding in findings:
        component = finding.component or {}
        is_go_stdlib = (component.get("ecosystem"), component.get("name")) == ("Go", "stdlib")
        written = spellings.get(component.get("version") or "", []) if is_go_stdlib else []
        if not written or len(written) > _MAX_GO_SPELLINGS:
            restored.append(finding)
            continue
        restored += [replace(finding, component={**component, "version": version}) for version in written]
    return restored


def _declared_spec_version(sbom_bytes: bytes) -> str:
    """The spec version a document claims, for the log line that says it was refused.

    osv-scanner names neither the version it read nor the ones it accepts, so
    without this a refusal cannot be told apart from a blank or malformed field.
    """
    try:
        document = json.loads(sbom_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return "not JSON"
    if not isinstance(document, dict):
        return "not a JSON object"
    for field in ("specVersion", "spdxVersion"):
        if field in document:
            return f"{field}={document[field]!r}"
    return "no specVersion or spdxVersion"


def _is_unsupported_spec_version(stderr: str) -> bool:
    """Whether osv-scanner refused the document over its spec version.

    Matched on stderr rather than on the exit code, because 127 is also the
    conventional shell code for "command not found" — a genuine failure that
    has to keep erroring. The scanner exits 127 for every extraction failure
    alike and says which one only in the message.

    Deliberately narrow, like the Dependency Track check it mirrors. A document
    that is actually malformed still gets its error result: reading a corrupt
    BOM as "not applicable" would hide the thing worth knowing.
    """
    haystack = (stderr or "").lower()
    return any(phrase in haystack for phrase in _UNSUPPORTED_SPEC_VERSION_PHRASES)


# Base metric weights from the CVSS v3.1 specification, section 7.4 (3.0 has the
# same ones), and the CVSS v2 guide, section 3.2.1.
_CVSS3_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0, "C": 1},
    "C": {"H": 0.56, "L": 0.22, "N": 0},
    "I": {"H": 0.56, "L": 0.22, "N": 0},
    "A": {"H": 0.56, "L": 0.22, "N": 0},
}
_CVSS3_PR_SCOPE_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS2_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"L": 0.395, "A": 0.646, "N": 1.0},
    "AC": {"H": 0.35, "M": 0.61, "L": 0.71},
    "Au": {"M": 0.45, "S": 0.56, "N": 0.704},
    "C": {"N": 0, "P": 0.275, "C": 0.66},
    "I": {"N": 0, "P": 0.275, "C": 0.66},
    "A": {"N": 0, "P": 0.275, "C": 0.66},
}

_UNDEFINED_CVSS_METRIC = re.compile(r"/[A-Z]+:X(?=/|$)")
# A 4.0 vector with no impact, which scores 0.0. A modified metric such as
# MVA:H replaces the base one, so a vector that has one is not matched.
_CVSS4_NO_IMPACT = re.compile(
    r"CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N(?=/|$)"
    r"(?!.*/M[VS][CIA]:[HLS])"
)

# How advisory sources word a severity. GitHub says "moderate".
_SEVERITY_LABELS = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}


class OSVPlugin(AssessmentPlugin):
    """OSV vulnerability scanning plugin.

    Scans SBOMs for known vulnerabilities using the osv-scanner binary.
    Supports both CycloneDX and SPDX formats.

    Attributes:
        VERSION: Plugin version (semantic versioning).
        DEFAULT_TIMEOUT: Default scanner timeout in seconds.
        DEFAULT_SCANNER_PATH: Default path to osv-scanner binary.

    Config options:
        timeout: Scanner timeout in seconds (default: DEFAULT_TIMEOUT).
        scanner_path: Path to osv-scanner binary (default: DEFAULT_SCANNER_PATH).
    """

    VERSION = "1.1.0"
    DEFAULT_TIMEOUT = 300
    DEFAULT_SCANNER_PATH = "/usr/local/bin/osv-scanner"
    # osv-scanner exits 0 when it matched nothing and 1 when it found
    # vulnerabilities. Every other code means the scan itself did not run to
    # completion, so its (empty) output says nothing about the SBOM.
    SUCCESS_EXIT_CODES = (0, 1)
    # Except this one: 128 is "no package sources found", which is the scanner
    # working correctly and having nothing to match — the case
    # ``_create_no_packages_result`` already exists for. Staging bears that out:
    # every exit-128 run was followed by the no-packages skip firing on its
    # stderr, while only exit 127 fell through to a clean result. Treating it as
    # a hard failure would turn a deliberate "Nothing scanned" into a
    # high-severity Scan Error for documents whose PURLs the scanner does not
    # recognise.
    NO_PACKAGE_SOURCES_EXIT_CODE = 128

    def get_metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return PluginMetadata(
            name="osv",
            version=self.VERSION,
            category=AssessmentCategory.SECURITY,
            supported_bom_types=["sbom"],
        )

    def assess(
        self,
        sbom_id: str,
        sbom_path: Path,
        dependency_status: dict[str, Any] | None = None,
        context: SBOMContext | None = None,
    ) -> AssessmentResult:
        """Scan SBOM for vulnerabilities using osv-scanner.

        The orchestrator provides files with a generic .json suffix, but
        osv-scanner requires .cdx.json or .spdx.json for format detection.
        This method creates a correctly-suffixed copy in the same temp
        directory and cleans it up after scanning.

        Args:
            sbom_id: The SBOM's primary key (for logging/reference).
            sbom_path: Path to the SBOM file on disk.
            dependency_status: Not used by this plugin.
            context: Optional pre-computed SBOM metadata from the orchestrator.

        Returns:
            AssessmentResult with vulnerability findings.
        """
        logger.info(f"[OSV] Starting vulnerability scan for SBOM {sbom_id}")

        timeout = self.config.get("timeout", self.DEFAULT_TIMEOUT)
        scanner_path = self.config.get("scanner_path", self.DEFAULT_SCANNER_PATH)

        # Read SBOM content for format detection
        try:
            sbom_bytes = sbom_path.read_bytes()
        except Exception as e:
            logger.error(f"[OSV] Failed to read SBOM file: {e}")
            return self._create_error_result(f"Failed to read SBOM: {e}")

        # osv-scanner has no SPDX 3 reader, so the scan runs against a copy
        # derived in a format it does know. The stored artifact is untouched
        # and the findings are reported against it (ADR-004).
        source_format = self._detect_format_name(sbom_bytes)
        converted_from: str | None = None
        if self._is_spdx3(sbom_bytes):
            source_format = "spdx3"
            try:
                sbom_bytes = to_cyclonedx(sbom_bytes)
            except ConversionFailed as exc:
                logger.warning(f"[OSV] SPDX 3.0 SBOM {sbom_id} could not be converted for scanning: {exc}")
                return self._create_conversion_failed_result(str(exc))
            converted_from = "SPDX-3.0"
            logger.info(f"[OSV] Scanning SBOM {sbom_id} through a derived CycloneDX copy")

        scan_bytes, go_spellings = _normalize_go_stdlib(sbom_bytes)
        # Determine correct file suffix and create temp copy if needed
        suffix = self._determine_file_suffix(sbom_bytes)
        scan_path = sbom_path
        temp_copy: Path | None = None

        # The cleanup below runs in the scan's own finally, which this write
        # precedes, so a failure here has to clear up after itself: a full
        # disk would otherwise raise out of assess() where every other read
        # failure returns a result, and leave a half-written file behind.
        try:
            if converted_from is not None or scan_bytes is not sbom_bytes:
                # The file on disk still holds the original, so the derived bytes
                # need a file of their own for the scanner to read.
                #
                # The name is built fresh rather than from the original's stem.
                # osv-scanner picks its extractor by suffix, and "x.spdx.json"
                # has a stem of "x.spdx", so a derived "x.spdx.converted.cdx.json"
                # matches the SPDX extractor as well as the CycloneDX one. The
                # SPDX pass then fails on CycloneDX content and takes the whole
                # run down with exit 127.
                temp_copy = sbom_path.parent / f"converted-{uuid4().hex}{suffix}"
                temp_copy.write_bytes(scan_bytes)
                scan_path = temp_copy
                logger.debug(f"[OSV] Wrote derived copy for scanning: {temp_copy}")
            elif not str(sbom_path).endswith(suffix):
                temp_copy = sbom_path.parent / f"{sbom_path.stem}{suffix}"
                shutil.copy2(sbom_path, temp_copy)
                scan_path = temp_copy
                logger.debug(f"[OSV] Created temp copy with suffix {suffix}: {temp_copy}")
        except OSError as exc:
            logger.error("[OSV] Could not stage SBOM %s for scanning: %s", sbom_id, exc)
            if temp_copy is not None:
                temp_copy.unlink(missing_ok=True)
            return self._create_error_result(f"Failed to prepare SBOM for scanning: {exc}")

        try:
            # Execute osv-scanner
            stdout, stderr, returncode = self._execute_scanner(scanner_path, scan_path, timeout)

            # "Nothing to scan" is reported as an exit code as well as on
            # stderr, and it is not a failure — checked before the abort guard
            # so it keeps the skipped result rather than being reclassified as
            # a high-severity error.
            if returncode == self.NO_PACKAGE_SOURCES_EXIT_CODE:
                logger.warning(
                    f"[OSV] Scan of SBOM {sbom_id} found no package sources; reporting as skipped rather than clean"
                )
                return self._create_no_packages_result(converted_from)

            # A spec version the bundled scanner does not know is a capability
            # gap, not a fault: the scan never ran, but the artifact is fine and
            # a later osv-scanner reads it without anyone intervening. Reported
            # as an error it becomes a high-severity Scan Error on a valid SBOM,
            # again on every scheduled rescan. Same reasoning, and the same
            # answer, as the Dependency Track plugin gives for the same
            # documents. Checked before the abort guard so it keeps the skip.
            if returncode not in self.SUCCESS_EXIT_CODES and _is_unsupported_spec_version(stderr):
                logger.info(
                    f"[OSV] SBOM {sbom_id} declares a spec version this osv-scanner does not accept "
                    f"({_declared_spec_version(sbom_bytes)}): {_collapse_for_log(stderr)}"
                )
                return self._create_unsupported_spec_version_result()

            # A scanner that aborted produces no findings for the same reason a
            # clean SBOM does — an empty result set — so the two are
            # indistinguishable downstream unless the exit code is checked
            # first. Falling through here published "0 vulnerabilities found"
            # for SBOMs osv-scanner never actually scanned.
            if returncode not in self.SUCCESS_EXIT_CODES:
                logger.error("[OSV] Scan of SBOM %s failed with exit code %s; reporting as error", sbom_id, returncode)
                return self._create_error_result(
                    f"osv-scanner exited with code {returncode} without completing the scan. "
                    "No vulnerability result can be inferred from this run."
                )

            # Parse results into findings
            findings = _as_the_sbom_wrote_them(self._parse_scan_output(stdout, returncode), go_spellings)

            # No findings can mean two opposite things: nothing was vulnerable,
            # or nothing was recognised. A Yocto SPDX document carries
            # ``pkg:yocto/...`` PURLs, which osv-scanner rejects as invalid and
            # skips, and the scan reports "found 0 packages" while exiting
            # cleanly. Reported as a pass, that renders a green "no known
            # vulnerabilities" badge over a build nothing was ever matched
            # against — the worst answer a security product can give.
            if not findings and self._matchable_package_count(stderr) == 0:
                logger.warning(
                    f"[OSV] Scan of SBOM {sbom_id} recognised no packages; reporting as skipped rather than clean"
                )
                return self._create_no_packages_result(converted_from)

            # Build severity summary
            by_severity: dict[str, int] = {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0,
                "unknown": 0,
            }
            for finding in findings:
                sev = finding.severity
                if sev in by_severity:
                    by_severity[sev] += 1
                else:
                    by_severity["unknown"] += 1

            summary = AssessmentSummary(
                total_findings=len(findings),
                by_severity=by_severity,
            )

            logger.info(f"[OSV] Completed scan for SBOM {sbom_id}: {len(findings)} vulnerabilities found")

            return AssessmentResult(
                plugin_name="osv",
                plugin_version=self.VERSION,
                category=AssessmentCategory.SECURITY.value,
                assessed_at=datetime.now(timezone.utc).isoformat(),
                summary=summary,
                findings=findings,
                metadata={
                    "scanner": "osv-scanner",
                    "sbom_format": source_format,
                    # Says the scan read a derived copy, so a surprising result
                    # is traceable to the conversion rather than to the scanner.
                    **({"converted_from": converted_from, "converted_to": CYCLONEDX_1_6} if converted_from else {}),
                },
            )

        except subprocess.TimeoutExpired as exc:
            # The exception carries whatever the scanner managed to write before
            # it was killed, and that is the only account of where it stalled —
            # the lockfile it was on, a network retry loop, the ecosystem it was
            # resolving. Discarding it left the same "exit condition preserved,
            # reason discarded" gap on this path that the non-zero-exit path was
            # fixed for. Decoded defensively: stderr is bytes when the call was
            # made without text mode, and a partial read can be invalid UTF-8.
            raw = exc.stderr
            partial = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes | bytearray) else (raw or "")
            detail = _collapse_for_log(partial)
            logger.error(
                f"[OSV] Scanner timed out after {timeout}s for SBOM {sbom_id}"
                + (f": {detail}" if detail else " with no output")
            )
            return self._create_error_result(f"OSV scanner timed out after {timeout} seconds")

        except FileNotFoundError:
            logger.error(f"[OSV] Scanner binary not found: {scanner_path}")
            return self._create_error_result(f"OSV scanner binary not found: {scanner_path}")

        finally:
            # Clean up temp copy
            if temp_copy and temp_copy.exists():
                temp_copy.unlink()
                logger.debug(f"[OSV] Cleaned up temp copy: {temp_copy}")

    def _determine_file_suffix(self, sbom_data: bytes) -> str:
        """Determine file suffix from SBOM content for osv-scanner format detection.

        Args:
            sbom_data: Raw SBOM bytes.

        Returns:
            File suffix string: ".cdx.json", ".spdx.json", or ".json".
        """
        try:
            content = json.loads(sbom_data.decode("utf-8"))
            if content.get("bomFormat") == "CycloneDX":
                return ".cdx.json"
            elif content.get("spdxVersion"):
                return ".spdx.json"
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass
        return ".json"

    def _detect_format_name(self, sbom_data: bytes) -> str:
        """Detect SBOM format name from content.

        Args:
            sbom_data: Raw SBOM bytes.

        Returns:
            Format string: "cyclonedx", "spdx", or "unknown".
        """
        try:
            content = json.loads(sbom_data.decode("utf-8"))
            if content.get("bomFormat") == "CycloneDX":
                return "cyclonedx"
            elif content.get("spdxVersion"):
                return "spdx"
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass
        return "unknown"

    @staticmethod
    def _is_spdx3(sbom_data: bytes) -> bool:
        """Whether raw SBOM bytes hold an SPDX 3.x document — parsing here,
        detection delegated to the one shared detector."""
        from sbomify.apps.plugins.builtins._spdx3_helpers import is_spdx3

        try:
            return is_spdx3(json.loads(sbom_data.decode("utf-8")))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return False

    def _create_conversion_failed_result(self, detail: str) -> AssessmentResult:
        """A document the converter would not read, reported as skipped.

        The scan never ran, and re-running changes nothing until the document
        or the converter does, so this carries ``unsupported_input`` like the
        sibling skips rather than presenting as a scan error on an artifact
        that may be perfectly valid.
        """
        return self.create_skipped_result(
            finding_id="osv:conversion-failed",
            title="SBOM Could Not Be Converted For Scanning",
            description=(
                "osv-scanner does not read SPDX 3.0, and this document could not be converted "
                "to a format it does read, so it was not scanned for vulnerabilities."
            ),
            unsupported_input=True,
            extra_metadata={
                "scanner": "osv-scanner",
                "sbom_format": "spdx3",
                "conversion_failed": True,
                "conversion_error": detail[:500],
            },
        )

    def _execute_scanner(
        self,
        scanner_path: str,
        sbom_path: Path,
        timeout: int,
    ) -> tuple[str, str, int]:
        """Execute osv-scanner binary.

        Args:
            scanner_path: Path to the osv-scanner binary.
            sbom_path: Path to the SBOM file.
            timeout: Timeout in seconds.

        Returns:
            Tuple of (stdout, stderr, returncode).

        Raises:
            subprocess.TimeoutExpired: If scanner exceeds timeout.
            FileNotFoundError: If scanner binary not found.
        """
        absolute_path = sbom_path.resolve()
        scan_command = [
            scanner_path,
            "scan",
            "source",
            "--lockfile",
            str(absolute_path),
            "--format",
            "json",
        ]

        logger.debug(f"[OSV] Executing: {' '.join(scan_command)}")

        # Use a minimal environment to avoid leaking unrelated secrets to the scanner.
        # Preserve a controlled PATH and selectively propagate proxy/TLS-related variables
        # that osv-scanner may rely on.
        scanner_env: dict[str, str] = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
        }
        for var_name in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "HOME",
        ):
            if var_name in os.environ:
                scanner_env[var_name] = os.environ[var_name]

        process = subprocess.run(
            scan_command,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            env=scanner_env,
            cwd=str(absolute_path.parent),
        )

        # Exit code 0 = no vulns, 1 = vulns found, 128 = nothing to scan,
        # anything else = the scan did not run to completion.
        #
        # Error rather than warning for the last group: it used to be advisory,
        # because the run carried on and published a result regardless, and it
        # is now the point at which the scan is abandoned. A line that reads as
        # non-fatal for an outcome the caller treats as fatal is what makes a
        # log hard to trust.
        #
        # 128 is excluded because assess() turns it into a skipped result, and
        # settings wires Sentry to capture on logger.error — so leaving it in
        # the error branch raised an incident for a Yocto SBOM the scanner
        # simply had no packages to match, every hour. A spec version the
        # scanner is too old to read is excluded for the same reason: assess()
        # skips it, and nobody should be paged because CycloneDX shipped a new
        # version.
        # assess() logs the rejected spec version itself, with the SBOM and the
        # version it declares, so it is not logged a second time here.
        if process.returncode == self.NO_PACKAGE_SOURCES_EXIT_CODE:
            logger.warning(f"[OSV] Scanner found no package sources: {_collapse_for_log(process.stderr)}")
        elif process.returncode not in self.SUCCESS_EXIT_CODES and not _is_unsupported_spec_version(process.stderr):
            logger.error("[OSV] Scanner returned code %s: %s", process.returncode, _collapse_for_log(process.stderr))

        return process.stdout, process.stderr, process.returncode

    def _parse_scan_output(self, stdout: str, returncode: int) -> list[Finding]:
        """Parse osv-scanner JSON output into Finding objects.

        Args:
            stdout: Scanner stdout (JSON).
            returncode: Scanner exit code.

        Returns:
            List of Finding objects.
        """
        if not stdout or returncode == 0:
            return []

        try:
            raw_results = json.loads(stdout)
        except json.JSONDecodeError as e:
            logger.error(f"[OSV] Failed to parse scanner output: {e}")
            return []

        findings: list[Finding] = []

        for result in raw_results.get("results", []):
            for package in result.get("packages", []):
                pkg_info = package.get("package", {})
                component = {
                    "name": pkg_info.get("name"),
                    "version": pkg_info.get("version"),
                    "ecosystem": pkg_info.get("ecosystem"),
                }

                for vuln in package.get("vulnerabilities", []):
                    severity, cvss_score = self._map_severity(vuln, package)
                    references = [ref.get("url") for ref in vuln.get("references", []) if ref.get("url")]
                    aliases = vuln.get("aliases", [])

                    # Extract timestamps
                    published_at = vuln.get("published")
                    modified_at = vuln.get("modified")

                    findings.append(
                        Finding(
                            id=vuln.get("id", "unknown"),
                            title=vuln.get("summary", vuln.get("id", "Unknown vulnerability")),
                            description=vuln.get("details", ""),
                            severity=severity,
                            component=component,
                            cvss_score=cvss_score,
                            references=references or None,
                            aliases=aliases or None,
                            published_at=published_at,
                            modified_at=modified_at,
                        )
                    )

        return findings

    def _map_severity(self, vuln: dict[str, Any], package: dict[str, Any] | None = None) -> tuple[str, float | None]:
        """Map OSV vulnerability data to severity level and CVSS score.

        Checks multiple sources in order:
        1. CVSS vector in the severity field
        2. Explicit severity in database_specific
        3. CVSS numeric scores in database_specific

        Args:
            vuln: OSV vulnerability dict.
            package: The osv-scanner package entry the vulnerability came from,
                which carries the scanner's own scores.

        Returns:
            Tuple of (severity_string, cvss_score_or_none).
        """
        # 1. CVSS vector in the severity field. V3 is checked first and the
        # others only as a fallback: preferring V3 keeps a finding's score
        # stable across a rescan once OSV adds a V4 entry to a record that
        # already had V3. Dependency Track findings use the same order.
        #
        # A 0.0 does not end the search. A denial of service can score 0.0 in
        # V3 and 8.7 in V4, and both are on the record.
        #
        # Within one version the highest score wins, as it does in osv-scanner.
        # A record can carry one from NVD and one from the vendor, in any order.
        scores: list[float | None] = []
        entries = self._severity_entries(vuln, package or {})
        for wanted in ("CVSS_V3", "CVSS_V4", "CVSS_V2"):
            for severity_item in entries:
                if severity_item.get("type") != wanted:
                    continue
                vector = severity_item.get("score")
                score = self._extract_cvss_score(vector)
                if score is None and wanted == "CVSS_V4":
                    score = self._scanner_cvss4_score(vuln.get("id"), vector, package or {})
                scores.append(score)
            best = max(filter(None, scores), default=None)
            if best:
                return self._score_to_severity(best), best

        # 2. The advisory source's own label. GitHub puts it on the record,
        # others on an affected range.
        ranges = [range_item for affected in vuln.get("affected", []) for range_item in affected.get("ranges", [])]
        for source in (vuln, *ranges):
            label = (source.get("database_specific") or {}).get("severity")
            if isinstance(label, list) and label:
                label = label[0]
            if isinstance(label, str) and label.lower() in _SEVERITY_LABELS:
                return _SEVERITY_LABELS[label.lower()], None

        # 3. Check CVSS scores in database_specific
        best_score: float | None = None
        for affected in vuln.get("affected", []):
            for range_item in affected.get("ranges", []):
                db_specific = range_item.get("database_specific", {})
                raw_score = db_specific.get("cvss_score") or db_specific.get("cvss_v3_score")
                if raw_score:
                    try:
                        score = float(raw_score)
                        if best_score is None or score > best_score:
                            best_score = score
                    except (ValueError, TypeError):
                        pass

        if best_score is not None:
            return self._score_to_severity(best_score), best_score

        # Every vector was read and none has an impact.
        if scores and all(score == 0 for score in scores):
            return self._score_to_severity(0.0), 0.0

        # Default
        return "medium", None

    @staticmethod
    def _severity_entries(vuln: dict[str, Any], package: dict[str, Any]) -> list[dict[str, Any]]:
        """The severity entries that apply to the scanned package.

        A record rates either the vulnerability or each affected package.
        Bitnami does the second.
        """
        if vuln.get("severity"):
            return list(vuln["severity"])
        scanned = package.get("package") or {}
        return [
            item
            for affected in vuln.get("affected") or []
            if all((affected.get("package") or {}).get(key) == scanned.get(key) for key in ("name", "ecosystem"))
            for item in affected.get("severity") or []
        ]

    @staticmethod
    def _extract_cvss_score(vector: Any) -> float | None:
        """Compute the base score of a CVSS 2.0, 3.0 or 3.1 vector.

        OSV carries the vector and never the number. osv-scanner reports a
        number, but only the highest one in a group of related records, and it
        groups an Ubuntu notice with every CVE that notice covers. So the score
        is worked out from the record's own vector.

        Args:
            vector: CVSS vector string, e.g. "CVSS:3.1/AV:N/..." or, for 2.0,
                "AV:N/AC:L/Au:N/...".

        Returns:
            The base score, or None when a base metric is missing, repeated or
            unknown. A CVSS 4.0 vector gives 0.0 when it has no impact, and
            None otherwise (see :meth:`_scanner_cvss4_score`).
        """
        if not isinstance(vector, str):
            return None
        if _CVSS4_NO_IMPACT.match(vector):
            return 0.0
        is_v3 = vector.startswith(("CVSS:3.0/", "CVSS:3.1/"))
        pairs = [part.split(":") for part in vector.split("/")[1 if is_v3 else 0 :]]
        if any(len(pair) != 2 for pair in pairs):
            return None
        metrics = dict(pairs)
        if len(metrics) != len(pairs):
            return None
        try:
            weight = {
                name: weights[metrics[name]] for name, weights in (_CVSS3_WEIGHTS if is_v3 else _CVSS2_WEIGHTS).items()
            }
        except KeyError:
            return None
        impact = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
        if not impact:
            return 0.0

        if not is_v3:
            impact *= 10.41
            exploitability = 20 * weight["AV"] * weight["AC"] * weight["Au"]
            return round((0.6 * impact + 0.4 * exploitability - 1.5) * 1.176, 1)

        if weight["S"]:
            weight["PR"] = _CVSS3_PR_SCOPE_CHANGED[metrics["PR"]]
            impact = 7.52 * (impact - 0.029) - 3.25 * (impact - 0.02) ** 15
        else:
            impact *= 6.42
        exploitability = 8.22 * weight["AV"] * weight["AC"] * weight["PR"] * weight["UI"]
        score = min((impact + exploitability) * (1.08 if weight["S"] else 1), 10)
        # Round up to one decimal the way the 3.1 specification (appendix A)
        # does, on integers, so a float a hair over 4.0 does not become 4.1.
        return math.ceil(round(score * 100_000) / 10_000) / 10

    @classmethod
    def _scanner_cvss4_score(cls, vuln_id: Any, vector: Any, package: dict[str, Any]) -> float | None:
        """The score osv-scanner worked out for a CVSS 4.0 vector.

        A 4.0 score comes from a table of 270 entries and an interpolation, so
        it is read from the scanner instead of computed here. The scanner gives
        one number per group of related records, the highest in the group. That
        number belongs to this vector only when every other vector in the group
        scores lower.

        Returns:
            The score, or None when the scanner's output does not settle it.
        """
        for group in package.get("groups") or []:
            if vuln_id not in group.get("ids", []):
                continue
            try:
                highest = float(group.get("max_severity"))
            except (TypeError, ValueError):
                return None
            # NVD writes out every undefined metric as "X" and GitHub leaves it
            # out. The two vectors mean the same.
            own = _UNDEFINED_CVSS_METRIC.sub("", str(vector))
            others = [
                cls._extract_cvss_score(item.get("score"))
                for record in package.get("vulnerabilities", [])
                if record.get("id") in group["ids"]
                for item in record.get("severity") or []
                if str(item.get("type")).startswith("CVSS_")
                and _UNDEFINED_CVSS_METRIC.sub("", str(item.get("score"))) != own
            ]
            return highest if all(score is not None and score < highest for score in others) else None
        return None

    @staticmethod
    def _score_to_severity(score: float) -> str:
        """Convert numeric CVSS score to severity level.

        Args:
            score: CVSS numeric score (0-10).

        Returns:
            Severity string: "critical", "high", "medium", "low", or "info" for
            a score of 0.0, which CVSS rates as None.
        """
        if score >= 9.0:
            return "critical"
        elif score >= 7.0:
            return "high"
        elif score >= 4.0:
            return "medium"
        return "low" if score > 0 else "info"

    _SCANNED_PACKAGES = re.compile(r"found (\d+) package", re.IGNORECASE)

    def _scanned_package_count(self, stderr: str) -> int | None:
        """How many packages osv-scanner said it recognised, or None if it did not say.

        The count is only on stderr. The JSON output lists packages that *have*
        vulnerabilities, so on a clean scan it cannot distinguish "500 scanned,
        none vulnerable" from "none scanned at all".

        None rather than 0 when the line is absent: a scanner version that
        phrases it differently must not turn every clean scan into a skip.
        """
        match = self._SCANNED_PACKAGES.search(stderr or "")
        return int(match.group(1)) if match else None

    # No digits and no newline between the count and the noun, so this cannot
    # reach across lines and pair a count with a different sentence's package.
    _FILTERED_PACKAGES = re.compile(r"filtered (\d+)[^\d\n]*package", re.IGNORECASE)

    def _matchable_package_count(self, stderr: str) -> int | None:
        """How many packages osv-scanner had left to match, or None if it did not say.

        "found N packages" counts what it parsed, not what it could look up. A
        package it parses and then cannot match is reported separately as
        filtered, and a scan where every package was filtered matched nothing
        against any advisory source however many it counted.

        A Yocto document is the case that makes the difference visible. Its
        purls are a type osv-scanner rejects, so with nothing else on the
        component it counts zero. Carry the CPE, which Dependency Track needs,
        and the same component is counted and then filtered, so the count alone
        would report a build nothing matched as a clean scan.
        """
        scanned = self._scanned_package_count(stderr)
        if scanned is None:
            return None
        filtered = self._FILTERED_PACKAGES.search(stderr or "")
        return max(scanned - (int(filtered.group(1)) if filtered else 0), 0)

    def _create_no_packages_result(self, converted_from: str | None = None) -> AssessmentResult:
        """A scan that recognised nothing, reported as skipped rather than clean.

        Skipped is the shape that already means "the plugin never scanned
        anything" — ``public_assessment_utils._is_run_skipped`` reads it and
        withholds the public pass, which is the whole point here.

        Carries the conversion provenance when there was one. This is the path
        a Yocto document takes, so without it the one outcome most likely to
        need explaining would be the one that does not say a copy was scanned.
        """
        finding = Finding(
            id="osv:no-packages",
            title="No Packages Recognized",
            description=(
                "None of the packages in this SBOM could be matched against an advisory "
                "source, so it was not scanned. OSV matches on package URL (purl). SBOMs "
                "from embedded builds such as Yocto identify their packages by CPE instead, "
                "and OSV cannot look those up. Dependency Track matches packages by CPE and "
                "can scan them. No vulnerability result can be inferred from this scan."
            ),
            status="warning",
            severity="info",
        )
        summary = AssessmentSummary(
            total_findings=1,
            pass_count=0,
            fail_count=0,
            warning_count=1,
            error_count=0,
        )
        return AssessmentResult(
            plugin_name="osv",
            plugin_version=self.VERSION,
            category=AssessmentCategory.SECURITY.value,
            assessed_at=datetime.now(timezone.utc).isoformat(),
            summary=summary,
            findings=[finding],
            metadata={
                "scanner": "osv-scanner",
                "skipped": True,
                "no_packages": True,
                **({"converted_from": converted_from, "converted_to": CYCLONEDX_1_6} if converted_from else {}),
            },
        )

    def _create_unsupported_spec_version_result(self) -> AssessmentResult:
        """A document the bundled scanner is too old to read, reported as skipped.

        ``unsupported_input`` is the marker the scheduled sweep's backoff reads:
        the next run gets the identical rejection, so re-scanning sooner than a
        scanner upgrade buys nothing. OSV's own sweeps already sit at a day and
        a week, which is longer than the backoff, so it changes nothing today —
        it is set because the marker means "the scanner cannot read this input"
        and this is that, and a shorter cadence must not have to remember.

        The scanner's own words stay in the log line, not in the description.
        They name the orchestrator's temp path, run to whatever length the
        scanner felt like, and say nothing the reader can act on: the SBOM is
        fine and the fix is a scanner upgrade they do not perform.
        """
        return self.create_skipped_result(
            finding_id="osv:unsupported-spec-version",
            title="Spec Version Not Supported",
            description=(
                "osv-scanner does not read this SBOM's spec version yet, so it was not "
                "scanned for vulnerabilities. Nothing is wrong with the SBOM. It will be "
                "scanned once the scanner supports the version."
            ),
            unsupported_input=True,
            extra_metadata={"scanner": "osv-scanner", "unsupported_spec_version": True},
        )

    def _create_error_result(self, error_message: str) -> AssessmentResult:
        """Create an error result when assessment cannot be completed.

        Args:
            error_message: Description of the error.

        Returns:
            AssessmentResult with error finding.
        """
        finding = Finding(
            id="osv:error",
            title="Scan Error",
            description=error_message,
            status="error",
            severity="high",
        )

        summary = AssessmentSummary(
            total_findings=1,
            pass_count=0,
            fail_count=0,
            warning_count=0,
            error_count=1,
        )

        return AssessmentResult(
            plugin_name="osv",
            plugin_version=self.VERSION,
            category=AssessmentCategory.SECURITY.value,
            assessed_at=datetime.now(timezone.utc).isoformat(),
            summary=summary,
            findings=[finding],
            metadata={"error": True},
        )
