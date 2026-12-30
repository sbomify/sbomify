"""
Shared S3 mocking utilities for tests.

This module provides consistent, reusable fixtures for mocking S3 operations
across all test files in the project.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Generator
from unittest.mock import MagicMock, Mock

import dramatiq
import pytest
from pytest_mock import MockerFixture


class MockStorageClient:
    """A mock StorageClient that mimics the real StorageClient interface with type safety."""

    def __init__(self, bucket_type: str = "SBOMS") -> None:
        self.bucket_type = bucket_type
        self.uploaded_files: dict[str, bytes] = {}
        self.should_raise_error = False
        self.error_message = "S3 operation failed"
        # Per-object call tracking so cache tests can assert what was fetched
        # (member SBOMs vs the cached aggregate) — #998.
        self.get_calls: list[str] = []

    def upload_data_as_file(self, bucket_name: str, object_name: str, data: bytes) -> None:
        """Mock upload_data_as_file method."""
        if self.should_raise_error:
            raise Exception(self.error_message)
        self.uploaded_files[object_name] = data

    def upload_media(self, object_name: str, data: bytes, content_type: str) -> None:
        """Mock upload_media method."""
        if self.bucket_type != "MEDIA":
            raise ValueError("This method is only for MEDIA bucket")
        if not content_type:
            raise ValueError("Media uploads need a ContentType")
        self.upload_data_as_file("media-bucket", object_name, data)

    def upload_sbom(self, data: bytes) -> str:
        """Mock upload_sbom method."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        filename = f"mock_sbom_{len(self.uploaded_files)}.json"
        self.upload_data_as_file("sboms-bucket", filename, data)
        return filename

    def upload_document(self, data: bytes) -> str:
        """Mock upload_document method."""
        if self.bucket_type != "DOCUMENTS":
            raise ValueError("This method is only for DOCUMENTS bucket")
        filename = f"mock_document_{len(self.uploaded_files)}.bin"
        self.upload_data_as_file("documents-bucket", filename, data)
        return filename

    def get_sbom_data(self, object_name: str) -> bytes | None:
        """Mock get_sbom_data method."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        if self.should_raise_error:
            raise Exception(self.error_message)
        self.get_calls.append(object_name)
        return self.uploaded_files.get(object_name)

    def get_cached_aggregate(self, object_name: str) -> bytes | None:
        """Mock get_cached_aggregate (#998): None on miss, never raises NoSuchKey."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        if self.should_raise_error:
            raise Exception(self.error_message)
        self.get_calls.append(object_name)
        return self.uploaded_files.get(object_name)

    def put_cached_aggregate(self, object_name: str, data: bytes) -> None:
        """Mock put_cached_aggregate (#998)."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        self.uploaded_files[object_name] = data

    def list_cached_aggregates(self, prefix: str) -> list[str]:
        """Mock list_cached_aggregates: keys under the prefix (for orphan GC)."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        return [key for key in self.uploaded_files if key.startswith(prefix)]

    def delete_cached_aggregate(self, object_name: str) -> None:
        """Mock delete_cached_aggregate (for orphan GC)."""
        if self.bucket_type != "SBOMS":
            raise ValueError("This method is only for SBOMS bucket")
        if self.should_raise_error:
            raise Exception(self.error_message)
        self.uploaded_files.pop(object_name, None)

    def get_document_data(self, object_name: str) -> bytes | None:
        """Mock get_document_data method."""
        if self.bucket_type != "DOCUMENTS":
            raise ValueError("This method is only for DOCUMENTS bucket")
        if self.should_raise_error:
            raise Exception(self.error_message)
        return self.uploaded_files.get(object_name)

    def get_file_data(self, bucket_name: str, file_path: str) -> bytes | None:
        """Mock get_file_data method."""
        if self.should_raise_error:
            raise Exception(self.error_message)
        return self.uploaded_files.get(file_path)

    def delete_object(self, bucket_name: str, object_name: str) -> None:
        """Mock delete_object method."""
        if self.should_raise_error:
            raise Exception(self.error_message)
        self.uploaded_files.pop(object_name, None)

    def delete_objects(self, bucket_name: str, object_names: list[str]) -> None:
        """Mock delete_objects method."""
        if self.should_raise_error:
            raise Exception(self.error_message)
        for object_name in object_names:
            self.uploaded_files.pop(object_name, None)

    def object_exists(self, bucket_name: str, object_name: str) -> bool:
        """Mock object_exists method."""
        if self.should_raise_error:
            raise Exception(self.error_message)
        return object_name in self.uploaded_files

    def generate_presigned_url(
        self,
        bucket_name: str,
        key: str,
        expires_in: int = 3600,
        response_headers: dict[str, str] | None = None,
    ) -> str:
        """Mock generate_presigned_url method."""
        if self.should_raise_error:
            raise Exception(self.error_message)
        return f"https://mock-storage.example.com/{bucket_name}/{key}?expires={expires_in}"

    def configure_error(self, should_raise: bool = True, message: str = "S3 operation failed") -> None:
        """Configure the mock to raise errors."""
        self.should_raise_error = should_raise
        self.error_message = message


@pytest.fixture
def mock_s3_client() -> Generator[MockStorageClient, None, None]:
    """Provide a mock StorageClient instance for testing."""
    yield MockStorageClient()


@pytest.fixture
def s3_mock(mocker: MockerFixture) -> Generator[MockStorageClient, None, None]:
    """
    Mock the core.object_store.StorageClient class completely.

    This fixture replaces the StorageClient class with our MockStorageClient
    and returns the mock instance for test configuration.
    """
    mock_client = MockStorageClient()
    mocker.patch("sbomify.apps.core.object_store.StorageClient", return_value=mock_client)
    yield mock_client


@pytest.fixture
def s3_documents_mock(mocker: MockerFixture) -> Generator[MockStorageClient, None, None]:
    """Mock StorageClient specifically configured for documents operations."""
    mock_client = MockStorageClient(bucket_type="DOCUMENTS")
    # Pre-populate with common test document data
    mock_client.uploaded_files["test_document.pdf"] = b"test document content"
    mock_client.uploaded_files["public_doc.pdf"] = b"public document content"
    mock_client.uploaded_files["private_doc.pdf"] = b"private document content"

    mocker.patch("sbomify.apps.core.object_store.StorageClient", return_value=mock_client)
    yield mock_client


@pytest.fixture
def s3_sboms_mock(mocker: MockerFixture) -> Generator[MockStorageClient, None, None]:
    """Mock StorageClient specifically configured for SBOM operations."""
    mock_client = MockStorageClient(bucket_type="SBOMS")

    # Pre-populate with common test SBOM data
    sample_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": "test-component", "type": "library", "version": "1.0.0"}},
    }
    mock_client.uploaded_files["test_sbom.json"] = json.dumps(sample_sbom).encode()

    # Also add a legacy 1.5 version for testing
    legacy_sbom = sample_sbom.copy()
    legacy_sbom["specVersion"] = "1.5"
    mock_client.uploaded_files["legacy_sbom.json"] = json.dumps(legacy_sbom).encode()

    mocker.patch("sbomify.apps.core.object_store.StorageClient", return_value=mock_client)
    yield mock_client


@pytest.fixture
def s3_error_mock(mocker: MockerFixture) -> Generator[MockStorageClient, None, None]:
    """Mock StorageClient that raises errors for testing error handling."""
    mock_client = MockStorageClient()
    mock_client.configure_error(should_raise=True, message="S3 service unavailable")

    mocker.patch("sbomify.apps.core.object_store.StorageClient", return_value=mock_client)
    yield mock_client


class MemoryObjectStore:
    """The store under ``StorageClient``, in memory, so a test sees the real keys and what each one holds."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.puts: list[str] = []
        self.down = False

    def _check(self) -> None:
        if self.down:
            raise ConnectionError("object storage is down")

    def put_object(self, bucket_name: str, key: str, data: bytes, content_type: str | None = None) -> None:
        self._check()
        self.puts.append(key)
        self.objects[key] = data

    def get_object(self, bucket_name: str, key: str) -> bytes | None:
        self._check()
        return self.objects.get(key)

    def delete_object(self, bucket_name: str, key: str) -> None:
        self.delete_objects(bucket_name, [key])

    def delete_objects(self, bucket_name: str, keys: list[str]) -> None:
        self._check()
        for key in keys:
            self.objects.pop(key, None)


def queued_file_deletes() -> list[dramatiq.Message[Any]]:
    """Take what the deletes so far queued for the ``stored_files`` worker, in the form it would read."""
    queue = getattr(dramatiq.get_broker(), "queues").get("stored_files")
    messages = []
    while queue and not queue.empty():
        messages.append(dramatiq.Message.decode(queue.get_nowait()))
    return messages


def run_file_deletes() -> None:
    """Run what the deletes so far queued, as the worker would."""
    for message in queued_file_deletes():
        dramatiq.get_broker().get_actor(message.actor_name)(*message.args, **message.kwargs)


@pytest.fixture
def object_store(mocker: MockerFixture) -> MemoryObjectStore:
    """Every ``StorageClient`` the code under test makes writes to this one store."""
    queued_file_deletes()  # what earlier tests left
    store = MemoryObjectStore()
    mocker.patch("sbomify.apps.core.object_store._create_store", return_value=store)
    return store


def create_s3_method_mock(
    mocker: MockerFixture, method_name: str, return_value: Any = None, side_effect: Exception | None = None
) -> Mock:
    """
    Create a mock for a specific StorageClient method.

    Args:
        mocker: pytest-mock fixture
        method_name: Name of the StorageClient method to mock (e.g., 'get_sbom_data')
        return_value: Value to return from the method
        side_effect: Exception to raise when method is called

    Returns:
        The mock object for further configuration
    """
    mock_path = f"sbomify.apps.core.object_store.StorageClient.{method_name}"

    if side_effect:
        return mocker.patch(mock_path, side_effect=side_effect)
    else:
        return mocker.patch(mock_path, return_value=return_value)


def create_documents_api_mock(mocker: MockerFixture, scenario: str = "success") -> MagicMock:
    """
    Create a mock specifically for documents.apis.StorageClient.

    Args:
        mocker: pytest-mock fixture
        scenario: Test scenario - 'success', 'upload_error', 'download_error', 'not_found'

    Returns:
        Mock StorageClient instance configured for the scenario
    """
    mock_s3_client = mocker.patch("sbomify.apps.documents.apis.StorageClient")
    mock_instance = MagicMock()
    mock_s3_client.return_value = mock_instance

    if scenario == "success":
        mock_instance.upload_document.return_value = "mocked_filename.pdf"
        mock_instance.get_document_data.return_value = b"test document content"
    elif scenario == "upload_error":
        mock_instance.upload_document.side_effect = Exception("S3 upload failed")
    elif scenario == "download_error":
        mock_instance.get_document_data.side_effect = Exception("S3 download failed")
    elif scenario == "not_found":
        mock_instance.get_document_data.return_value = None
    else:
        raise ValueError(f"Unknown scenario: {scenario}")

    return mock_instance


def create_documents_views_mock(mocker: MockerFixture, scenario: str = "success") -> MagicMock:
    """
    Create a mock specifically for documents.views.StorageClient.

    Args:
        mocker: pytest-mock fixture
        scenario: Test scenario - 'success', 'upload_error', 'download_error', 'not_found'

    Returns:
        Mock StorageClient instance configured for the scenario
    """
    mock_s3_client = mocker.patch("sbomify.apps.documents.views.document_download.StorageClient")
    mock_instance = MagicMock()
    mock_s3_client.return_value = mock_instance

    if scenario == "success":
        mock_instance.upload_document.return_value = "mocked_filename.pdf"
        mock_instance.get_document_data.return_value = b"test document content"
    elif scenario == "upload_error":
        mock_instance.upload_document.side_effect = Exception("S3 upload failed")
    elif scenario == "download_error":
        mock_instance.get_document_data.side_effect = Exception("S3 download failed")
    elif scenario == "not_found":
        mock_instance.get_document_data.return_value = None
    else:
        raise ValueError(f"Unknown scenario: {scenario}")

    return mock_instance


# Type aliases for better type hints
StorageMockFactory = Callable[[str], MockStorageClient]
StorageMethodMock = Callable[[str, Any, Exception | None], Mock]
