"""
Object Storage

Utilities for working with object storage: any S3-compatible service through
boto3, or Google Cloud Storage natively. Credentials are optional on both, which
is what enables cloud workload identity (IRSA, EKS Pod Identity, GKE Workload
Identity through Application Default Credentials). See ADR-0007.
"""

from __future__ import annotations

import functools
import hashlib
import logging
import re
import threading
from abc import ABC, abstractmethod
from collections.abc import Generator, Iterator
from dataclasses import dataclass
from typing import Any, Literal

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from django.conf import settings

log = logging.getLogger(__name__)

# One marker for every artifact path that may strand an object, so an operator
# (or a future reaper) has a single string to search for.
ORPHANED_OBJECT_MARKER = "Potential orphaned S3 object after IntegrityError"


def log_orphaned_object(object_name: str) -> None:
    """Record an object whose row was never written, for later reconciliation.

    An artifact upload stores the object before it writes the row, so losing the
    race on a uniqueness constraint can leave the object behind. We deliberately
    do NOT delete it here: under READ COMMITTED a synchronous reference check can
    race with a concurrent transaction that has uploaded the same key but not yet
    committed its row, and deleting then breaks a live artifact. A stranded object
    is recoverable, a deleted one that something points at is not.

    Document keys are the SHA-256 of their content, so an object is only ever
    stranded when the losing upload carried different bytes; identical content
    resolves to the key the winning row already references.
    """
    log.warning("%s: %s", ORPHANED_OBJECT_MARKER, object_name)


#: The most keys one S3 DeleteObjects request accepts.
DELETE_OBJECTS_LIMIT = 1000

#: How much of a stored object a download holds in memory at a time.
DOWNLOAD_PIECE_BYTES = 1024 * 1024


@dataclass(frozen=True)
class LargeObject:
    """A stored object of more than one piece, read from storage as ``pieces`` is walked."""

    size: int
    pieces: Generator[bytes]


class ObjectStoreClient(ABC):
    """Base class for object storage backends."""

    @abstractmethod
    def put_object(self, bucket_name: str, key: str, data: bytes, content_type: str | None = None) -> None: ...

    @abstractmethod
    def get_object(self, bucket_name: str, key: str) -> bytes | None: ...

    @abstractmethod
    def get_object_range(self, bucket_name: str, key: str, start: int, length: int) -> bytes | None: ...

    def get_object_prefix(self, bucket_name: str, key: str, length: int) -> bytes | None:
        """At most the first ``length`` bytes of the object, or ``None`` if it is not there."""
        return self.get_object_range(bucket_name, key, 0, length)

    @abstractmethod
    def delete_object(self, bucket_name: str, key: str) -> None: ...

    @abstractmethod
    def delete_objects(self, bucket_name: str, keys: list[str]) -> None: ...

    @abstractmethod
    def list_objects(self, bucket_name: str, prefix: str) -> list[str]: ...

    @abstractmethod
    def iter_objects(self, bucket_name: str, prefix: str) -> Iterator[str]: ...

    @abstractmethod
    def object_exists(self, bucket_name: str, key: str) -> bool: ...

    @abstractmethod
    def object_size(self, bucket_name: str, key: str) -> int | None: ...

    @abstractmethod
    def upload_file(self, bucket_name: str, file_path: str, key: str) -> None: ...

    @abstractmethod
    def download_file(self, bucket_name: str, key: str, file_path: str) -> None: ...

    @abstractmethod
    def generate_presigned_url(
        self,
        bucket_name: str,
        key: str,
        expires_in: int = 3600,
        response_headers: dict[str, str] | None = None,
    ) -> str: ...

    @abstractmethod
    def close(self) -> None:
        """Close the idle connections to the service. Using the client again opens new ones."""


def _transfer_config() -> Config:
    """Bounded timeouts and retries for object-storage transfers.

    Without an explicit ``Config``, botocore waits 60 seconds on a single
    connect and 60 more on a single read. Both of those sit inside background
    tasks with their own, shorter time limits — the VEX re-apply allows two
    minutes for all its work — so one unresponsive read consumed half the task's
    budget and the task died with ``TimeLimitExceeded`` in the middle of a
    socket read, rather than failing the read and retrying it.

    ``standard`` mode is the retry behaviour to want here: it backs off between
    attempts and covers connection errors and 5xx, where the ``legacy`` default
    is narrower. Three attempts inside a 10s connect and a 30s read stay well
    under every caller's limit.

    The read timeout is per socket read, not per transfer, so a large artifact
    is unaffected: it only has to keep producing bytes.

    ``signature_version`` is pinned rather than left to be resolved. A
    presigned GET carrying response-header overrides (the CRA bundle
    download) is rejected with SignatureDoesNotMatch by SeaweedFS under the
    default configuration and accepted when this is set, even though the
    default already resolves to s3v4. Addressing style is left alone
    deliberately: it makes no difference here, and forcing path-style would
    break AWS buckets created after Sept 2020.
    """
    return Config(
        signature_version="s3v4",
        connect_timeout=int(getattr(settings, "AWS_CONNECT_TIMEOUT", 10)),
        read_timeout=int(getattr(settings, "AWS_READ_TIMEOUT", 30)),
        retries={"max_attempts": 3, "mode": "standard"},
    )


class S3ObjectStoreClient(ObjectStoreClient):
    """S3-compatible storage backend using boto3. Works with AWS S3, Cloudflare R2, and Minio."""

    def __init__(
        self,
        region: str | None = None,
        endpoint_url: str | None = None,
        access_key: str | None = None,
        secret_key: str | None = None,
    ) -> None:
        self._boto3_kwargs: dict[str, Any] = {
            "region_name": region,
            "endpoint_url": endpoint_url,
            "aws_access_key_id": access_key,
            "aws_secret_access_key": secret_key,
            "config": _transfer_config(),
        }
        self._resource: Any = boto3.resource("s3", **self._boto3_kwargs)
        self._client_instance: Any | None = None

    def __repr__(self) -> str:
        return (
            f"S3ObjectStoreClient(region={self._boto3_kwargs['region_name']!r}, "
            f"endpoint_url={self._boto3_kwargs['endpoint_url']!r})"
        )

    def put_object(self, bucket_name: str, key: str, data: bytes, content_type: str | None = None) -> None:
        extra = {"ContentType": content_type} if content_type else {}
        self._resource.Bucket(bucket_name).put_object(Key=key, Body=data, **extra)

    def get_object(self, bucket_name: str, key: str) -> bytes | None:
        try:
            response = self._resource.Bucket(bucket_name).Object(key).get()
            return response["Body"].read()  # type: ignore[no-any-return]
        except ClientError as e:
            # Only a missing object is absence. "404" is checked alongside
            # "NoSuchKey" because non-AWS implementations (Minio, R2) report a
            # missing key by status code alone. A missing *bucket* reports
            # NoSuchBucket, so it still raises rather than reading as empty.
            if e.response.get("Error", {}).get("Code") in ("NoSuchKey", "404"):
                return None
            raise

    def get_object_range(self, bucket_name: str, key: str, start: int, length: int) -> bytes | None:
        """At most ``length`` bytes of the object from ``start``, or ``None`` if it is not there.

        A ranged GET, so a caller with a size ceiling gets a bounded read from a
        store that answers GetObject but not HEAD.
        """
        try:
            response = self._resource.Bucket(bucket_name).Object(key).get(Range=f"bytes={start}-{start + length - 1}")
            return response["Body"].read()  # type: ignore[no-any-return]
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code")
            if code in ("NoSuchKey", "404"):
                return None
            # A range is unsatisfiable only when it starts at or past the end.
            if code in ("InvalidRange", "416"):
                return b""
            raise

    def delete_object(self, bucket_name: str, key: str) -> None:
        self._resource.Object(bucket_name, key).delete()

    def delete_objects(self, bucket_name: str, keys: list[str]) -> None:
        # One request per 1000 keys, the most DeleteObjects takes, rather than
        # one per key. A key that is already gone is not an error.
        for start in range(0, len(keys), DELETE_OBJECTS_LIMIT):
            chunk = keys[start : start + DELETE_OBJECTS_LIMIT]
            response = self._resource.Bucket(bucket_name).delete_objects(
                Delete={"Objects": [{"Key": key} for key in chunk], "Quiet": True}
            )
            if errors := response.get("Errors"):
                first = errors[0]
                raise RuntimeError(
                    f"{len(errors)} of {len(chunk)} deletes failed, first {first.get('Key')}: {first.get('Code')}"
                )

    def list_objects(self, bucket_name: str, prefix: str) -> list[str]:
        return list(self.iter_objects(bucket_name, prefix))

    def iter_objects(self, bucket_name: str, prefix: str) -> Iterator[str]:
        # The collection pages through the listing as it is walked, so only one
        # page of keys is held at a time.
        return (obj.key for obj in self._resource.Bucket(bucket_name).objects.filter(Prefix=prefix))

    def object_exists(self, bucket_name: str, key: str) -> bool:
        # HEAD rather than a prefix listing: listing needs the separate
        # ListBucket permission, which least-privilege policies often withhold
        # while still granting GetObject, and it costs more for one key.
        try:
            self._resource.Object(bucket_name, key).load()
            return True
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in ("NoSuchKey", "404"):
                return False
            raise

    def object_size(self, bucket_name: str, key: str) -> int | None:
        """The stored object's size in bytes, or ``None`` if it is not there.

        A HEAD, like ``object_exists``, so a caller with a size ceiling can
        refuse an object before paying to download it.
        """
        try:
            return int(self._resource.Object(bucket_name, key).content_length)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in ("NoSuchKey", "404"):
                return None
            raise

    def upload_file(self, bucket_name: str, file_path: str, key: str) -> None:
        self._resource.Bucket(bucket_name).upload_file(file_path, key)

    def download_file(self, bucket_name: str, key: str, file_path: str) -> None:
        self._resource.Bucket(bucket_name).download_file(key, file_path)

    @property
    def _client(self) -> Any:
        # Not thread-safe: assumes instances are not shared across threads (per-request lifecycle).
        if self._client_instance is None:
            self._client_instance = boto3.client("s3", **self._boto3_kwargs)
        return self._client_instance

    def generate_presigned_url(
        self,
        bucket_name: str,
        key: str,
        expires_in: int = 3600,
        response_headers: dict[str, str] | None = None,
    ) -> str:
        if expires_in <= 0:
            raise ValueError(f"expires_in must be positive, got {expires_in}")
        # Response-header overrides (ResponseContentDisposition,
        # ResponseContentType) are signed into the URL, so callers that need a
        # download to arrive as an attachment rather than render inline can say
        # so without reaching past this class for a raw boto3 client.
        #
        # Applied first so Bucket and Key always come from this call's own
        # arguments: the other order would let a stray "Bucket" in the mapping
        # sign a URL for a different object than the caller named.
        params: dict[str, str] = dict(response_headers or {})
        params["Bucket"] = bucket_name
        params["Key"] = key
        url: str = self._client.generate_presigned_url(
            "get_object",
            Params=params,
            ExpiresIn=expires_in,
        )
        return url

    def close(self) -> None:
        # Sentry's boto3 hook leaves each response in a reference cycle, and the
        # last one holds its socket. That one closes at the next garbage collection.
        self._resource.meta.client.close()


class ObjectStoreUnavailableError(BotoCoreError):
    """The storage service could not be reached or authenticated against.

    A ``BotoCoreError`` so callers that already treat an unreachable S3 as
    a transient failure treat an unreachable GCS the same way.
    """

    fmt = "Object storage unavailable: {detail}"


def _gcs_client_error(exc: Exception, code: str, operation: str) -> ClientError:
    """Express a GCS failure in the S3 error vocabulary the callers handle.

    Every caller of the storage layer was written against boto3, and several
    branch on ``ClientError`` codes (``NoSuchKey``, ``NoSuchBucket``). Raising
    the same shape from the GCS backend keeps those callers backend-agnostic
    without teaching each one a second exception hierarchy.
    """
    error = ClientError({"Error": {"Code": code, "Message": str(exc)}}, operation)
    error.__cause__ = exc
    return error


# GCS answers with HTTP statuses; callers written against S3 read error codes.
# 404 and 403 are handled separately (absence, NoSuchBucket, AccessDenied).
# Anything unlisted keeps its numeric status as the code.
_GCS_STATUS_TO_S3_CODE = {
    400: "InvalidRequest",
    401: "AccessDenied",
    409: "OperationAborted",
    412: "PreconditionFailed",
    429: "SlowDown",
    500: "InternalError",
    502: "ServiceUnavailable",
    503: "ServiceUnavailable",
    504: "ServiceUnavailable",
}


@functools.cache
def _iam_signing_types() -> tuple[type, type]:
    """A time-bounded HTTP request and a Signing credential backed by IAM signBlob.

    Built lazily so the google libraries are only imported by the GCS backend.

    google-cloud-storage's own keyless path (``access_token`` +
    ``service_account_email``) runs signBlob under ``DEFAULT_RETRY`` with
    google-auth's 120s per-request timeout, on the web request that asked for
    the URL, and reports a refusal as a bare ``TransportError``. Signing through
    ``google.auth.iam.Signer`` with this request keeps every call inside the
    backend's own connect/read timeouts (at most three attempts, retried only on
    5xx), and lets a refusal be told apart from an outage.
    """
    from google.auth import credentials as gcreds
    from google.auth import iam
    from google.auth.exceptions import TransportError
    from google.auth.transport.requests import Request

    class BoundedRequest:
        """google-auth's Request with our timeout on every call, whatever the caller asks for."""

        def __init__(self, timeout: tuple[int, int]) -> None:
            self._request = Request()
            self._timeout = timeout

        def __call__(self, url: str, method: str = "GET", body: Any = None, headers: Any = None, **kwargs: Any) -> Any:
            kwargs["timeout"] = self._timeout
            return self._request(url=url, method=method, body=body, headers=headers, **kwargs)

    signer_factory: Any = iam.Signer

    class IAMSigningCredentials(gcreds.Signing):
        def __init__(self, request: Any, credentials: Any, email: str) -> None:
            self._email = email
            self._signer = signer_factory(request, credentials, email)

        @property
        def signer_email(self) -> str:
            return self._email

        @property
        def signer(self) -> Any:
            return self._signer

        def sign_bytes(self, message: bytes) -> bytes:
            from google.api_core import exceptions as gexc

            try:
                signature: bytes = self._signer.sign(message)
            except TransportError as e:
                # IAM refused (the account lacks roles/iam.serviceAccountTokenCreator,
                # the signing account does not exist, or the API is disabled): a
                # misconfiguration, not an outage.
                text = str(e)
                if any(
                    marker in text
                    for marker in ("PERMISSION_DENIED", "NOT_FOUND", "SERVICE_DISABLED", '"code": 403', '"code": 404')
                ):
                    forbidden: Any = gexc.Forbidden
                    raise forbidden(text) from e
                raise
            return signature

    return BoundedRequest, IAMSigningCredentials


# The response-header overrides S3 can sign into a GET URL, mapped onto the
# keyword generate_signed_url takes for the same header. Only those the
# application actually uses are listed; anything else is refused rather than
# silently dropped from the URL.
_GCS_RESPONSE_HEADER_KWARGS = {
    "ResponseContentDisposition": "response_disposition",
    "ResponseContentType": "response_type",
}


class GCSObjectStoreClient(ObjectStoreClient):
    """Google Cloud Storage backend using google-cloud-storage.

    Authenticates with Application Default Credentials: GKE Workload Identity,
    a service account attached to a VM, ``GOOGLE_APPLICATION_CREDENTIALS``, or
    the emulator named by ``STORAGE_EMULATOR_HOST``. No static keys are read.

    Signed URLs need a signer. A service-account key signs locally. Workload
    Identity and VM credentials hold no key, so the URL is signed through the
    IAM Credentials ``signBlob`` API as the workload's own service account (or
    ``signing_service_account`` when set), which needs
    ``roles/iam.serviceAccountTokenCreator`` on that account.
    """

    # google-cloud-storage recommends a client per thread; the underlying
    # HTTP session is not documented as thread-safe. Building one is not free
    # (credential discovery may call the metadata server), so it is kept per
    # thread rather than per StorageClient.
    _local = threading.local()

    def __init__(self, project: str | None = None, signing_service_account: str | None = None) -> None:
        from google.cloud.storage.retry import DEFAULT_RETRY

        self._project = project
        self._signing_service_account = signing_service_account
        self._timeout = (
            int(getattr(settings, "AWS_CONNECT_TIMEOUT", 10)),
            int(getattr(settings, "AWS_READ_TIMEOUT", 30)),
        )
        # The SDK checks its retry deadline before starting the next request.
        # A 20s retry window plus one last 10s connect / 30s read leaves room
        # for the rest of the VEX actor's work inside its 120s time limit.
        self._retry = DEFAULT_RETRY.with_timeout(20)

    def __repr__(self) -> str:
        return f"GCSObjectStoreClient(project={self._project!r})"

    @property
    def _client(self) -> Any:
        clients: dict[str | None, Any] = getattr(self._local, "clients", None) or {}
        client = clients.get(self._project)
        if client is None:
            from google.auth.exceptions import GoogleAuthError
            from google.cloud.storage import Client as GCSClient

            try:
                client = GCSClient(project=self._project)
            except GoogleAuthError as e:
                raise ObjectStoreUnavailableError(detail=str(e)) from e
            clients[self._project] = client
            self._local.clients = clients
        return client

    def _blob(self, bucket_name: str, key: str) -> Any:
        return self._client.bucket(bucket_name).blob(key)

    def _call(self, operation: str, fn: Any, *, missing_object: Any = ...) -> Any:
        """Run ``fn``, translating GCS failures into S3-shaped errors.

        ``missing_object`` is returned in place of raising when the *object*
        is absent. A missing *bucket* is a misconfiguration, never absence, so
        it always raises ``NoSuchBucket``, as S3 does.
        """
        from google.api_core import exceptions as gexc
        from google.auth.exceptions import GoogleAuthError

        try:
            return fn()
        except gexc.NotFound as e:
            if "bucket does not exist" in str(e).lower():
                raise _gcs_client_error(e, "NoSuchBucket", operation) from e
            if missing_object is not ...:
                return missing_object
            raise _gcs_client_error(e, "NoSuchKey", operation) from e
        except gexc.Forbidden as e:
            raise _gcs_client_error(e, "AccessDenied", operation) from e
        except gexc.GoogleAPICallError as e:
            code = _GCS_STATUS_TO_S3_CODE.get(int(e.code), str(e.code)) if e.code else "InternalError"
            raise _gcs_client_error(e, code, operation) from e
        except (GoogleAuthError, gexc.RetryError) as e:
            # Unreachable, timed out after retries, or no usable credentials:
            # the same family boto3 reports as BotoCoreError (including its
            # NoCredentialsError).
            raise ObjectStoreUnavailableError(detail=str(e)) from e

    def put_object(self, bucket_name: str, key: str, data: bytes, content_type: str | None = None) -> None:
        # GCS would otherwise label raw bytes text/plain; S3 uses
        # binary/octet-stream. Keep the neutral type when none is given.
        blob = self._blob(bucket_name, key)
        self._call(
            "PutObject",
            lambda: blob.upload_from_string(
                data, content_type=content_type or "application/octet-stream", timeout=self._timeout, retry=self._retry
            ),
        )

    def get_object(self, bucket_name: str, key: str) -> bytes | None:
        blob = self._blob(bucket_name, key)
        result: bytes | None = self._call(
            "GetObject", lambda: blob.download_as_bytes(timeout=self._timeout, retry=self._retry), missing_object=None
        )
        return result

    def get_object_range(self, bucket_name: str, key: str, start: int, length: int) -> bytes | None:
        """At most ``length`` bytes of the object from ``start``, or ``None`` if it is not there."""
        from google.api_core import exceptions as gexc

        blob = self._blob(bucket_name, key)

        def _ranged_get() -> bytes:
            try:
                # Checksums cover the whole object, so a ranged read cannot be checked.
                data: bytes = blob.download_as_bytes(
                    start=start,
                    end=start + length - 1,
                    checksum=None,
                    timeout=self._timeout,
                    retry=self._retry,
                )
                return data
            except gexc.RequestRangeNotSatisfiable:
                # A range is unsatisfiable only when it starts at or past the end.
                return b""

        result: bytes | None = self._call("GetObject", _ranged_get, missing_object=None)
        return result

    def delete_object(self, bucket_name: str, key: str) -> None:
        # S3 DeleteObject succeeds on an absent key; match that so a retried
        # cleanup does not fail on the second pass.
        blob = self._blob(bucket_name, key)
        self._call("DeleteObject", lambda: blob.delete(timeout=self._timeout, retry=self._retry), missing_object=None)

    def delete_objects(self, bucket_name: str, keys: list[str]) -> None:
        # GCS has no multi-object delete. Its JSON batch endpoint bypasses the
        # SDK's retry and timeout handling that bounds every other call here,
        # so delete one key at a time. A key that is already gone is not an
        # error, as with S3.
        for key in keys:
            self.delete_object(bucket_name, key)

    def list_objects(self, bucket_name: str, prefix: str) -> list[str]:
        return list(self.iter_objects(bucket_name, prefix))

    def iter_objects(self, bucket_name: str, prefix: str) -> Iterator[str]:
        # list_blobs pages lazily as it is walked, like the S3 collection.
        blobs = self._call(
            "ListObjects",
            lambda: self._client.list_blobs(bucket_name, prefix=prefix, timeout=self._timeout, retry=self._retry),
        )

        def _walk() -> Iterator[str]:
            iterator = iter(blobs)
            while True:
                blob = self._call("ListObjects", lambda: next(iterator, None))
                if blob is None:
                    return
                yield blob.name

        return _walk()

    def object_exists(self, bucket_name: str, key: str) -> bool:
        # A metadata GET, not a listing: it needs storage.objects.get only.
        blob = self._blob(bucket_name, key)

        def _head() -> bool:
            blob.reload(timeout=self._timeout, retry=self._retry)
            return True

        exists: bool = self._call("HeadObject", _head, missing_object=False)
        return exists

    def object_size(self, bucket_name: str, key: str) -> int | None:
        """The stored object's size in bytes, or ``None`` if it is not there."""
        blob = self._blob(bucket_name, key)

        def _head() -> int:
            blob.reload(timeout=self._timeout, retry=self._retry)
            return int(blob.size)

        size: int | None = self._call("HeadObject", _head, missing_object=None)
        return size

    def upload_file(self, bucket_name: str, file_path: str, key: str) -> None:
        blob = self._blob(bucket_name, key)
        self._call("PutObject", lambda: blob.upload_from_filename(file_path, timeout=self._timeout, retry=self._retry))

    def download_file(self, bucket_name: str, key: str, file_path: str) -> None:
        blob = self._blob(bucket_name, key)
        self._call("GetObject", lambda: blob.download_to_filename(file_path, timeout=self._timeout, retry=self._retry))

    def _signing_credentials(self) -> Any:
        """Credentials that can sign: the key itself, or IAM signBlob without one."""
        from google.auth import credentials as gcreds

        credentials = self._client._credentials
        if isinstance(credentials, gcreds.Signing) and not self._signing_service_account:
            return credentials

        # Keyless credentials (Workload Identity, a VM's attached account) sign
        # through IAM as the workload's own service account, or the configured one.
        bounded_request, iam_signing_credentials = _iam_signing_types()
        request = bounded_request(self._timeout)
        if not credentials.valid:
            credentials.refresh(request)
        email = self._signing_service_account or getattr(credentials, "service_account_email", None)
        if not email or email == "default":
            raise ObjectStoreUnavailableError(
                detail=(
                    "cannot sign a GCS URL: the credentials hold no private key and name no service "
                    "account. Set GCS_SIGNING_SERVICE_ACCOUNT."
                )
            )
        return iam_signing_credentials(request, credentials, email)

    def generate_presigned_url(
        self,
        bucket_name: str,
        key: str,
        expires_in: int = 3600,
        response_headers: dict[str, str] | None = None,
    ) -> str:
        from datetime import timedelta

        if expires_in <= 0:
            raise ValueError(f"expires_in must be positive, got {expires_in}")
        kwargs: dict[str, Any] = {}
        for header, value in (response_headers or {}).items():
            if header not in _GCS_RESPONSE_HEADER_KWARGS:
                raise ValueError(f"Unsupported response header override for GCS: {header!r}")
            kwargs[_GCS_RESPONSE_HEADER_KWARGS[header]] = value

        blob = self._blob(bucket_name, key)

        def _sign() -> str:
            # The credential lookup may refresh a token, so it sits inside the
            # translated call along with the signBlob request itself.
            url: str = blob.generate_signed_url(
                version="v4",
                expiration=timedelta(seconds=expires_in),
                method="GET",
                credentials=self._signing_credentials(),
                **kwargs,
            )
            return url

        signed: str = self._call("GetObject", _sign)
        return signed

    def close(self) -> None:
        self._client.close()


_VALID_BUCKET_TYPES = ("MEDIA", "SBOMS", "DOCUMENTS")


def _create_store(bucket_type: Literal["MEDIA", "SBOMS", "DOCUMENTS"]) -> ObjectStoreClient:
    """Create a storage backend based on STORAGE_BACKEND setting."""
    if bucket_type not in _VALID_BUCKET_TYPES:
        raise ValueError(f"Invalid bucket_type: {bucket_type!r}. Must be one of {_VALID_BUCKET_TYPES}")

    if settings.STORAGE_BACKEND == "s3":
        return S3ObjectStoreClient(
            region=settings.AWS_REGION or None,
            endpoint_url=settings.AWS_ENDPOINT_URL_S3 or None,
            access_key=getattr(settings, f"AWS_{bucket_type}_ACCESS_KEY_ID", None) or None,
            secret_key=getattr(settings, f"AWS_{bucket_type}_SECRET_ACCESS_KEY", None) or None,
        )

    if settings.STORAGE_BACKEND == "gcs":
        # One identity for every bucket: GCS access is granted per bucket in
        # IAM, not per credential, so there are no per-bucket keys to pick.
        return GCSObjectStoreClient(
            project=settings.GCS_PROJECT_ID or None,
            signing_service_account=settings.GCS_SIGNING_SERVICE_ACCOUNT or None,
        )

    raise ValueError(f"Unsupported STORAGE_BACKEND: {settings.STORAGE_BACKEND!r}. Supported values: 's3', 'gcs'")


class StorageClient:
    """Domain-level storage client. Delegates to an ObjectStoreClient backend."""

    def __init__(self, bucket_type: Literal["MEDIA", "SBOMS", "DOCUMENTS"]) -> None:
        self.bucket_type = bucket_type
        self._store: ObjectStoreClient = _create_store(bucket_type)

    def upload_data_as_file(self, bucket_name: str, object_name: str, data: bytes) -> None:
        self._store.put_object(bucket_name, object_name, data)

    def upload_media(self, object_name: str, data: bytes, content_type: str) -> None:
        if self.bucket_type != "MEDIA":
            raise ValueError("This method is only for MEDIA bucket")

        # The media bucket is served to browsers as-is, so nothing goes in without a type of its own.
        if not content_type:
            raise ValueError("Media uploads need a ContentType")
        self._store.put_object(settings.AWS_MEDIA_STORAGE_BUCKET_NAME, object_name, data, content_type)

    @staticmethod
    def sbom_object_name(data: bytes) -> str:
        """The key ``upload_sbom`` stores ``data`` under: identical bytes share one object."""
        return hashlib.sha256(data).hexdigest() + ".json"

    def upload_sbom(self, data: bytes) -> str:
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")

        object_name = self.sbom_object_name(data)
        self.upload_data_as_file(settings.AWS_SBOMS_STORAGE_BUCKET_NAME, object_name, data)

        return object_name

    def get_sbom_data(self, object_name: str) -> bytes | None:
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")

        return self.get_file_data(settings.AWS_SBOMS_STORAGE_BUCKET_NAME, object_name)

    def get_sbom_data_prefix(self, object_name: str, length: int) -> bytes | None:
        """At most the first ``length`` bytes of a stored SBOM, or ``None`` if it is missing."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")

        return self._store.get_object_prefix(settings.AWS_SBOMS_STORAGE_BUCKET_NAME, object_name, length)

    def get_sbom_size(self, object_name: str) -> int | None:
        """Size of a stored SBOM in bytes, without downloading it."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")

        return self._store.object_size(settings.AWS_SBOMS_STORAGE_BUCKET_NAME, object_name)

    def get_cached_aggregate(self, object_name: str) -> bytes | None:
        """Return a cached aggregated-SBOM blob by key, or None if absent (#998).

        Aggregated release/product SBOMs are expensive to build (O(N) member
        fetches). For public releases the result is content-addressed (the key
        embeds an artifact-set hash), so it is cached in the SBOMS bucket and
        served directly on repeat downloads. A missing key returns ``None``.
        """
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        return self.get_file_data(settings.AWS_SBOMS_STORAGE_BUCKET_NAME, object_name)

    def put_cached_aggregate(self, object_name: str, data: bytes) -> None:
        """Store a built aggregated-SBOM blob under the given cache key (#998)."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        self.upload_data_as_file(settings.AWS_SBOMS_STORAGE_BUCKET_NAME, object_name, data)

    def list_cached_aggregates(self, prefix: str) -> list[str]:
        """Return cached-aggregate object keys under ``prefix`` (for orphan GC)."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        return self._store.list_objects(settings.AWS_SBOMS_STORAGE_BUCKET_NAME, prefix)

    def iter_cached_aggregates(self, prefix: str) -> Iterator[str]:
        """Object keys under ``prefix``, read one listing page at a time, for a prefix too large to hold."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        return self._store.iter_objects(settings.AWS_SBOMS_STORAGE_BUCKET_NAME, prefix)

    def delete_cached_aggregate(self, object_name: str) -> None:
        """Delete one cached-aggregate object by key (for orphan GC)."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        self.delete_object(settings.AWS_SBOMS_STORAGE_BUCKET_NAME, object_name)

    _HEX_SHA256_RE = re.compile(r"[a-f0-9]{64}\Z")

    def _upload_sbom_artifact(self, sbom_id: str, sbom_hash: str, data: bytes, suffix: str) -> str:
        """Upload an artifact associated with an SBOM. Named: <sbom_id>/<hash><suffix>"""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        if not self._HEX_SHA256_RE.fullmatch(sbom_hash):
            raise ValueError(f"Invalid SHA-256 hash: {sbom_hash!r}")
        object_name = f"{sbom_id}/{sbom_hash}{suffix}"
        self.upload_data_as_file(settings.AWS_SBOMS_STORAGE_BUCKET_NAME, object_name, data)
        return object_name

    def upload_sbom_signature(self, sbom_id: str, sbom_hash: str, data: bytes) -> str:
        """Upload a signature blob for an SBOM."""
        return self._upload_sbom_artifact(sbom_id, sbom_hash, data, ".sig")

    def upload_sbom_provenance(self, sbom_id: str, sbom_hash: str, data: bytes) -> str:
        """Upload a provenance attestation for an SBOM."""
        return self._upload_sbom_artifact(sbom_id, sbom_hash, data, ".provenance.json")

    def upload_document(self, data: bytes) -> str:
        if self.bucket_type != "DOCUMENTS":
            raise ValueError("This method is only for DOCUMENTS bucket")

        object_name = hashlib.sha256(data).hexdigest() + ".bin"
        self.upload_data_as_file(settings.AWS_DOCUMENTS_STORAGE_BUCKET_NAME, object_name, data)

        return object_name

    def get_document_data(self, object_name: str) -> bytes | None:
        if self.bucket_type != "DOCUMENTS":
            raise ValueError("This method is only for DOCUMENTS bucket")

        return self.get_file_data(settings.AWS_DOCUMENTS_STORAGE_BUCKET_NAME, object_name)

    def upload_file(self, bucket_name: str, file_path: str, object_name: str) -> None:
        self._store.upload_file(bucket_name, file_path, object_name)

    def download_file(self, bucket_name: str, object_name: str, file_path: str) -> None:
        self._store.download_file(bucket_name, object_name, file_path)

    def get_file_data(self, bucket_name: str, file_path: str) -> bytes | None:
        return self._store.get_object(bucket_name, file_path)

    def get_download(self, object_name: str) -> bytes | LargeObject | None:
        """An object of this client's bucket to send to a caller, or ``None`` if it is missing.

        The content itself when it fits in one piece. Every further piece is a
        request of its own, so a caller who reads slowly or hangs up keeps no
        storage response open, and a store that closes idle connections does not
        cut the slow one off.

        Only for SBOMs and documents, which are stored under a hash of their
        content: the pieces of an object that can be replaced under its key,
        such as a signature, could come from two versions of it.
        """
        bucket_name = getattr(settings, f"AWS_{self.bucket_type}_STORAGE_BUCKET_NAME")
        piece = self._store.get_object_prefix(bucket_name, object_name, DOWNLOAD_PIECE_BYTES)
        if piece is None or len(piece) < DOWNLOAD_PIECE_BYTES:
            return piece
        size = self._store.object_size(bucket_name, object_name)
        if size is None:
            return None
        if size == len(piece):
            return piece
        return LargeObject(size, self._pieces(bucket_name, object_name, piece, size))

    def _pieces(self, bucket_name: str, object_name: str, piece: bytes | None, size: int) -> Generator[bytes]:
        read = 0
        try:
            while piece:
                yield piece
                read += len(piece)
                if read == size:
                    return
                piece = self._store.get_object_range(bucket_name, object_name, read, DOWNLOAD_PIECE_BYTES)
            raise RuntimeError(f"Stored object {object_name} ended at {read} of {size} bytes")
        finally:
            self._store.close()

    def delete_object(self, bucket_name: str, object_name: str) -> None:
        self._store.delete_object(bucket_name, object_name)

    def delete_objects(self, bucket_name: str, object_names: list[str]) -> None:
        self._store.delete_objects(bucket_name, object_names)

    def object_exists(self, bucket_name: str, object_name: str) -> bool:
        """Return whether an object is present, without fetching its body."""
        return self._store.object_exists(bucket_name, object_name)

    def generate_presigned_url(
        self,
        bucket_name: str,
        key: str,
        expires_in: int = 3600,
        response_headers: dict[str, str] | None = None,
    ) -> str:
        return self._store.generate_presigned_url(bucket_name, key, expires_in, response_headers)
