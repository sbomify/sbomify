"""Mapping a Vanta programme onto the controls models."""

from __future__ import annotations

from typing import Any

import pytest
from django.db import IntegrityError, transaction
from django.utils import timezone

from sbomify.apps.controls.models import Control, ControlCatalog, ControlStatus, ControlStatusLog
from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.services import vanta_sync
from sbomify.apps.integrations.services.vanta_sync import sync
from sbomify.apps.teams.fixtures import sample_team_with_owner_member  # noqa: F401

pytestmark = pytest.mark.django_db


class FakeVantaClient:
    """Stands in for the API, and counts what the sync asked it for."""

    def __init__(self, frameworks: list[dict], controls: dict[str, list[dict]], details: dict[str, dict]) -> None:
        self._frameworks = frameworks
        self._controls = controls
        self._details = details
        self.detail_calls: list[str] = []
        # Unset means the framework detail could not be read, which is also
        # what every test written before linking existed expects.
        self.requirements: dict[str, list[dict] | None] = {}

    def frameworks(self):
        return iter(self._frameworks)

    def framework_controls(self, framework_id: str):
        return iter(self._controls.get(framework_id, []))

    def control(self, control_id: str) -> dict[str, Any]:
        self.detail_calls.append(control_id)
        return self._details.get(control_id, {})

    def framework_requirements(self, framework_id: str) -> list[dict] | None:
        return self.requirements.get(framework_id)


@pytest.fixture
def install_client(monkeypatch, vanta_credentials):
    """Swap the real client out and hand the test the fake it will use."""

    def _install(frameworks, controls, details) -> FakeVantaClient:
        fake = FakeVantaClient(frameworks, controls, details)
        monkeypatch.setattr(vanta_sync, "VantaClient", lambda token, base_url: fake)
        monkeypatch.setattr(vanta_sync, "access_token", lambda integration, provider: "vat_token")
        return fake

    return _install


SOC2 = {"id": "fw_soc2", "displayName": "SOC 2 Type II", "shorthandName": "SOC 2"}
ISO = {"id": "fw_iso", "displayName": "ISO 27001", "shorthandName": "ISO 27001"}


def _control(vanta_id: str, code: str, name: str, domain: str) -> dict[str, Any]:
    return {"id": vanta_id, "externalId": code, "name": name, "description": f"{name} description", "domains": [domain]}


class TestPublicMonitoringRefresh:
    @pytest.mark.parametrize("outcome", ["no_frameworks", "no_controls", "partial", "missing_id", "complete"])
    def test_only_a_framework_with_a_complete_refresh_is_monitored(
        self, connected_vanta, install_client, outcome
    ) -> None:
        from sbomify.apps.controls.services.public_service import get_public_controls_list
        from sbomify.apps.integrations.services.sync import run_sync

        controls = {
            "fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")],
            "fw_iso": [_control("c2", "A.1", "ISO control", "Security")],
        }
        details = {"c1": {"status": "COMPLETED"}, "c2": {"status": "COMPLETED"}}
        install_client([SOC2, ISO], controls, details)
        assert run_sync(connected_vanta).ok
        ControlCatalog.objects.filter(team=connected_vanta.team).update(is_published=True)
        before = get_public_controls_list(connected_vanta.team).value
        assert before and all(framework["catalog"]["is_monitored"] for framework in before)
        first_sync = connected_vanta.last_sync_at

        # ISO is fully refreshed while SOC 2 returns no data or only part of a
        # readable response. ISO's success must not renew SOC 2's claim.
        frameworks = [SOC2, ISO]
        if outcome == "no_frameworks":
            frameworks = []
        elif outcome == "no_controls":
            controls["fw_soc2"] = []
        elif outcome == "partial":
            controls["fw_soc2"].append(_control("unreadable", "CC1.2", "Unreadable", "Security"))
        elif outcome == "missing_id":
            controls["fw_soc2"].append({"name": "No identity"})
        install_client(frameworks, controls, details)
        assert run_sync(connected_vanta).ok
        assert connected_vanta.last_sync_at > first_sync

        after = get_public_controls_list(connected_vanta.team).value
        assert after
        by_name = {framework["catalog"]["name"]: framework for framework in after}
        soc2 = by_name["SOC 2 Type II"]
        assert soc2["passing_count"] == 1
        assert soc2["catalog"]["is_monitored"] is (outcome == "complete")
        assert by_name["ISO 27001"]["catalog"]["is_monitored"] is (outcome != "no_frameworks")


class _RawResponse:
    def __init__(self, payload: object) -> None:
        self.status_code = 200
        self._payload = payload

    def json(self) -> object:
        return self._payload


class TestAMalformedControlsListThroughTheRealClient:
    """The client drops list entries that are not objects; the sync must still notice them."""

    def test_a_null_entry_does_not_renew_the_monitored_claim(
        self, connected_vanta, monkeypatch, vanta_credentials, vanta_sleeps
    ) -> None:
        from sbomify.apps.controls.services.public_service import get_public_controls_list
        from sbomify.apps.integrations.providers import vanta as vanta_module
        from sbomify.apps.integrations.services.sync import run_sync

        def page(items: list[object]) -> dict:
            return {"results": {"data": items, "pageInfo": {"hasNextPage": False}}}

        soc2_controls: list[object] = [_control("c1", "CC1.1", "Control environment", "Security")]

        def fake_request(method, url, **kwargs):
            path = url.split("api.vanta.example", 1)[1]
            if path == "/v1/frameworks":
                return _RawResponse(page([SOC2]))
            if path == "/v1/frameworks/fw_soc2/controls":
                return _RawResponse(page(soc2_controls))
            if path == "/v1/controls/c1":
                return _RawResponse({"id": "c1", "status": "COMPLETED"})
            return _RawResponse({})

        monkeypatch.setattr(vanta_module, "request_with_retry", fake_request)
        monkeypatch.setattr(vanta_sync, "access_token", lambda integration, provider: "vat_token")

        assert run_sync(connected_vanta).ok
        ControlCatalog.objects.filter(team=connected_vanta.team).update(is_published=True)
        assert get_public_controls_list(connected_vanta.team).value[0]["catalog"]["is_monitored"] is True

        # Exactly the shape from review: one readable control and a null. The
        # client keeps c1, whose status reads fine, so only the dropped entry
        # says the list was not whole.
        soc2_controls[:] = [{"id": "c1"}, None]

        assert run_sync(connected_vanta).ok
        framework = get_public_controls_list(connected_vanta.team).value[0]
        assert framework["catalog"]["is_monitored"] is False
        assert framework["passing_count"] == 1


class TestFirstSync:
    def test_creates_a_catalogue_per_framework(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )

        result = sync(connected_vanta)

        assert result.ok
        catalog = ControlCatalog.objects.get(team=connected_vanta.team, source=ControlCatalog.Source.VANTA)
        assert catalog.name == "SOC 2 Type II"
        assert catalog.external_id == "fw_soc2"
        assert result.value["frameworks"] == 1
        assert result.value["controls"] == 1

    def test_a_new_framework_is_not_published_until_someone_says_so(self, connected_vanta, install_client) -> None:
        """Connecting reads data. Putting it on a public page is a second decision.

        Active because the workspace does track the framework; unpublished
        because nobody has said to show it to their customers.
        """
        install_client([SOC2], {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]}, {})

        sync(connected_vanta)

        catalog = ControlCatalog.objects.get(team=connected_vanta.team, source=ControlCatalog.Source.VANTA)
        assert catalog.is_active is True
        assert catalog.is_published is False

    def test_maps_the_control_fields_a_reader_sees(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )

        sync(connected_vanta)

        control = Control.objects.get(catalog__external_id="fw_soc2")
        assert control.control_id == "CC1.1"
        assert control.external_id == "c1"
        assert control.title == "Control environment"
        assert control.group == "Security"

    def test_a_control_with_no_external_code_falls_back_to_its_vanta_id(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [{"id": "c_custom", "name": "Our own control", "domains": []}]},
            {"c_custom": {"status": "NOT_STARTED"}},
        )

        sync(connected_vanta)

        control = Control.objects.get(catalog__external_id="fw_soc2")
        assert control.control_id == "c_custom"
        assert control.group == "General"

    def test_a_framework_with_no_id_is_skipped(self, connected_vanta, install_client) -> None:
        install_client([{"displayName": "Nameless"}], {}, {})

        result = sync(connected_vanta)

        assert result.value["frameworks"] == 0
        assert not ControlCatalog.objects.filter(team=connected_vanta.team).exists()


class TestStatusMapping:
    @pytest.mark.parametrize(
        ("vanta_status", "expected"),
        [
            ("COMPLETED", ControlStatus.Status.COMPLIANT),
            ("IN_PROGRESS", ControlStatus.Status.PARTIAL),
            ("NOT_STARTED", ControlStatus.Status.NOT_IMPLEMENTED),
            ("NO_EVIDENCE_MAPPED", ControlStatus.Status.NOT_IMPLEMENTED),
            ("SOMETHING_NEW", ControlStatus.Status.NOT_IMPLEMENTED),
            ("", ControlStatus.Status.NOT_IMPLEMENTED),
        ],
    )
    def test_every_vanta_state_lands_somewhere_scoreable(
        self, connected_vanta, install_client, vanta_status, expected
    ) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": vanta_status}},
        )

        sync(connected_vanta)

        status = ControlStatus.objects.get(control__control_id="CC1.1", product__isnull=True)
        assert status.status == expected
        assert status.notes == vanta_sync.SYNC_NOTE

    def test_a_status_change_is_logged_once(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "IN_PROGRESS"}},
        )
        sync(connected_vanta)

        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        result = sync(connected_vanta)

        assert result.value["statuses_changed"] == 1
        logs = list(ControlStatusLog.objects.filter(control__control_id="CC1.1").order_by("created_at"))
        assert [(log.old_status, log.new_status) for log in logs] == [
            ("", ControlStatus.Status.PARTIAL),
            (ControlStatus.Status.PARTIAL, ControlStatus.Status.COMPLIANT),
        ]

    def test_an_unchanged_status_is_not_logged_again(self, connected_vanta, install_client) -> None:
        for _ in range(2):
            install_client(
                [SOC2],
                {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
                {"c1": {"status": "COMPLETED"}},
            )
            sync(connected_vanta)

        assert ControlStatusLog.objects.filter(control__control_id="CC1.1").count() == 1

    def test_a_product_override_survives_a_sync(self, connected_vanta, install_client) -> None:
        """Vanta describes the organisation, so a per-product decision stays the workspace's."""
        from sbomify.apps.core.models import Product

        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "NOT_STARTED"}},
        )
        sync(connected_vanta)

        control = Control.objects.get(control_id="CC1.1")
        product = Product.objects.create(team=connected_vanta.team, name="Widget")
        ControlStatus.objects.create(control=control, product=product, status=ControlStatus.Status.NOT_APPLICABLE)

        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        assert ControlStatus.objects.get(control=control, product=product).status == ControlStatus.Status.NOT_APPLICABLE


class TestResync:
    def test_updates_in_place_rather_than_duplicating(self, connected_vanta, install_client) -> None:
        for _ in range(2):
            install_client(
                [SOC2],
                {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
                {"c1": {"status": "COMPLETED"}},
            )
            sync(connected_vanta)

        assert ControlCatalog.objects.filter(team=connected_vanta.team).count() == 1
        assert Control.objects.filter(catalog__external_id="fw_soc2").count() == 1

    def test_a_renamed_framework_keeps_its_catalogue(self, connected_vanta, install_client) -> None:
        install_client([SOC2], {"fw_soc2": []}, {})
        sync(connected_vanta)
        original_id = ControlCatalog.objects.get(external_id="fw_soc2").id

        install_client([{**SOC2, "displayName": "SOC 2 (Type II)"}], {"fw_soc2": []}, {})
        sync(connected_vanta)

        catalog = ControlCatalog.objects.get(external_id="fw_soc2")
        assert catalog.id == original_id
        assert catalog.name == "SOC 2 (Type II)"

    def test_a_control_vanta_dropped_is_removed(self, connected_vanta, install_client) -> None:
        """A leftover row has no status, so it would score as "not met" forever."""
        install_client(
            [SOC2],
            {
                "fw_soc2": [
                    _control("c1", "CC1.1", "Control environment", "Security"),
                    _control("c2", "CC1.2", "Board oversight", "Security"),
                ]
            },
            {"c1": {"status": "COMPLETED"}, "c2": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        result = sync(connected_vanta)

        # The control count, not every cascaded row it took with it.
        assert result.value["controls_removed"] == 1
        assert list(Control.objects.filter(catalog__external_id="fw_soc2").values_list("control_id", flat=True)) == [
            "CC1.1"
        ]

    def test_a_framework_vanta_dropped_is_unpublished_but_kept(self, connected_vanta, install_client) -> None:
        install_client([SOC2, ISO], {"fw_soc2": [], "fw_iso": []}, {})
        sync(connected_vanta)
        ControlCatalog.objects.filter(team=connected_vanta.team).update(is_published=True)

        install_client([SOC2], {"fw_soc2": []}, {})
        sync(connected_vanta)

        assert ControlCatalog.objects.get(external_id="fw_iso").is_published is False
        assert ControlCatalog.objects.get(external_id="fw_soc2").is_published is True
        # Kept, not deleted: the status history is worth more than the row.
        assert ControlCatalog.objects.filter(external_id="fw_iso").exists()

    def test_a_hand_maintained_catalogue_is_never_touched(self, connected_vanta, install_client) -> None:
        builtin = ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="2024",
            source=ControlCatalog.Source.BUILTIN,
            is_active=True,
            is_published=True,
        )
        install_client([SOC2], {"fw_soc2": []}, {})

        sync(connected_vanta)

        builtin.refresh_from_db()
        assert builtin.is_active is True
        assert builtin.is_published is True


class TestRequestBudget:
    def test_a_control_in_two_frameworks_is_fetched_once(self, connected_vanta, install_client) -> None:
        shared = _control("c_shared", "CC1.1", "Control environment", "Security")
        fake = install_client(
            [SOC2, ISO],
            {"fw_soc2": [shared], "fw_iso": [shared]},
            {"c_shared": {"status": "COMPLETED"}},
        )

        sync(connected_vanta)

        assert fake.detail_calls == ["c_shared"]


class TestAnEmptyAnswerIsNotAnInstruction:
    """The client is tolerant of a body it cannot parse, so "nothing came back"
    and "there is nothing" arrive here as the same empty list. Neither one may
    be treated as "delete what you have".
    """

    def test_a_framework_that_returns_no_controls_keeps_the_ones_it_has(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        install_client([SOC2], {"fw_soc2": []}, {})
        result = sync(connected_vanta)

        assert result.ok
        assert Control.objects.filter(catalog__external_id="fw_soc2").count() == 1
        assert result.value["controls_removed"] == 0

    def test_the_statuses_survive_too(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        install_client([SOC2], {"fw_soc2": []}, {})
        sync(connected_vanta)

        assert (
            ControlStatus.objects.get(control__control_id="CC1.1", product__isnull=True).status
            == ControlStatus.Status.COMPLIANT
        )

    def test_no_frameworks_at_all_leaves_published_ones_alone(self, connected_vanta, install_client) -> None:
        """Otherwise one unparseable response empties the whole trust center."""
        install_client([SOC2], {"fw_soc2": []}, {})
        sync(connected_vanta)
        ControlCatalog.objects.filter(team=connected_vanta.team).update(is_published=True)

        install_client([], {}, {})
        result = sync(connected_vanta)

        assert result.ok
        assert result.value["frameworks"] == 0
        assert ControlCatalog.objects.get(external_id="fw_soc2").is_published is True


class TestOversizedProviderStrings:
    """Every string here is someone else's and the columns are bounded."""

    def test_a_long_control_code_is_cut_to_fit(self, connected_vanta, install_client) -> None:
        long_code = "CC" + "9" * 200
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", long_code, "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )

        result = sync(connected_vanta)

        assert result.ok
        control = Control.objects.get(catalog__external_id="fw_soc2")
        assert control.control_id == long_code[:50]

    def test_a_long_title_and_domain_are_cut_to_fit(self, connected_vanta, install_client) -> None:
        payload = _control("c1", "CC1.1", "T" * 900, "D" * 400)
        install_client([SOC2], {"fw_soc2": [payload]}, {"c1": {"status": "COMPLETED"}})

        result = sync(connected_vanta)

        assert result.ok
        control = Control.objects.get(catalog__external_id="fw_soc2")
        assert len(control.title) == 500
        assert len(control.group) == 255

    def test_a_long_framework_name_is_cut_to_fit(self, connected_vanta, install_client) -> None:
        install_client([{"id": "fw_long", "displayName": "F" * 400}], {"fw_long": []}, {})

        result = sync(connected_vanta)

        assert result.ok
        assert len(ControlCatalog.objects.get(external_id="fw_long").name) == 255

    def test_a_long_framework_id_is_cut_to_fit_and_found_again(self, connected_vanta, install_client) -> None:
        """Stored and looked up the same way, so the next sync finds the row it made."""
        long_id = "fw_" + "9" * 300
        install_client(
            [{"id": long_id, "displayName": "Long Framework"}],
            {long_id: [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )

        assert sync(connected_vanta).ok
        assert sync(connected_vanta).ok

        catalog = ControlCatalog.objects.get(team=connected_vanta.team, source=ControlCatalog.Source.VANTA)
        assert len(catalog.external_id) <= 255
        assert catalog.controls.count() == 1

    def test_two_long_framework_ids_that_share_a_prefix_stay_two_catalogues(
        self, connected_vanta, install_client
    ) -> None:
        """Cut to the column, both would be one key, and one catalogue would take both frameworks."""
        shared = "fw_" + "9" * 300
        first, second = shared + "a", shared + "b"
        install_client(
            [{"id": first, "displayName": "First"}, {"id": second, "displayName": "Second"}],
            {first: [_control("c1", "CC1.1", "One", "Security")], second: [_control("c2", "CC2.1", "Two", "Security")]},
            {"c1": {"status": "COMPLETED"}, "c2": {"status": "COMPLETED"}},
        )

        assert sync(connected_vanta).ok
        assert sync(connected_vanta).ok

        catalogs = ControlCatalog.objects.filter(team=connected_vanta.team, source=ControlCatalog.Source.VANTA)
        assert sorted((c.name, c.controls.count()) for c in catalogs) == [("First", 1), ("Second", 1)]

    def test_two_long_control_ids_that_share_a_prefix_stay_two_controls(self, connected_vanta, install_client) -> None:
        """Cut to the column, the second would find the first's row and overwrite its status."""
        shared = "ctl_" + "9" * 300
        first, second = shared + "a", shared + "b"
        install_client(
            [SOC2],
            {"fw_soc2": [_control(first, "CC1.1", "One", "Security"), _control(second, "CC1.2", "Two", "Security")]},
            {first: {"status": "COMPLETED"}, second: {"status": "NOT_STARTED"}},
        )

        assert sync(connected_vanta).ok
        assert sync(connected_vanta).ok

        statuses = {
            status.control.control_id: status.status
            for status in ControlStatus.objects.filter(control__catalog__external_id="fw_soc2", product__isnull=True)
        }
        assert statuses == {
            "CC1.1": ControlStatus.Status.COMPLIANT,
            "CC1.2": ControlStatus.Status.NOT_IMPLEMENTED,
        }

    def test_two_long_control_ids_without_a_code_stay_two_controls(self, connected_vanta, install_client) -> None:
        """With no code, each control is labelled by its Vanta id. Cut alike, the
        second would find the first's label taken and take over its row."""
        shared = "ctl_" + "9" * 60
        first, second = shared + "a", shared + "b"
        install_client(
            [SOC2],
            {"fw_soc2": [{"id": first, "name": "One", "domains": []}, {"id": second, "name": "Two", "domains": []}]},
            {first: {"status": "COMPLETED"}, second: {"status": "NOT_STARTED"}},
        )

        assert sync(connected_vanta).ok

        controls = Control.objects.filter(catalog__external_id="fw_soc2")
        assert sorted(controls.values_list("external_id", flat=True)) == [first, second]
        assert len({control.control_id for control in controls}) == 2
        assert all(len(control.control_id) <= 50 for control in controls)

    def test_two_long_framework_ids_that_fall_back_to_their_ids_stay_apart(
        self, connected_vanta, install_client
    ) -> None:
        """A name and version the workspace already holds sends each framework to its
        own id as a version. Cut alike, the second insert would hit the first's
        name and version and fail the sync."""
        ControlCatalog.objects.create(
            team=connected_vanta.team, name="Custom", version="Custom v1", source=ControlCatalog.Source.BUILTIN
        )
        shared = "fw_" + "9" * 60
        first, second = shared + "a", shared + "b"
        framework = {"displayName": "Custom", "shorthandName": "Custom v1"}
        install_client([{"id": first, **framework}, {"id": second, **framework}], {first: [], second: []}, {})

        assert sync(connected_vanta).ok

        versions = list(
            ControlCatalog.objects.filter(team=connected_vanta.team, source=ControlCatalog.Source.VANTA).values_list(
                "version", flat=True
            )
        )
        assert len(set(versions)) == 2
        assert all(len(version) <= 50 for version in versions)


class TestAFrameworkExistsOnce:
    """One catalog per framework, enforced where a race cannot get past it.

    Two syncs of the same account can both miss the lookup and both insert.
    Left alone that splits one framework's controls and statuses across two
    catalogs, and later syncs pick between them by whichever row comes back
    first.
    """

    def test_the_database_refuses_a_second_catalogue_for_one_framework(self, connected_vanta) -> None:
        ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="SOC 2",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_soc2",
        )

        # The savepoint is what keeps the refusal from poisoning the test's own
        # transaction, and is why the sync wraps its insert the same way.
        with pytest.raises(IntegrityError), transaction.atomic():
            ControlCatalog.objects.create(
                team=connected_vanta.team,
                name="SOC 2 Type II",
                version="fw_soc2",
                source=ControlCatalog.Source.VANTA,
                external_id="fw_soc2",
            )

    def test_hand_maintained_catalogues_still_coexist(self, connected_vanta) -> None:
        """They carry no external id, so uniqueness must not apply to them."""
        for version in ("2017", "2024"):
            ControlCatalog.objects.create(
                team=connected_vanta.team,
                name="SOC 2 Type II",
                version=version,
                source=ControlCatalog.Source.BUILTIN,
            )

        assert ControlCatalog.objects.filter(team=connected_vanta.team, external_id="").count() == 2

    def test_a_name_collision_with_a_builtin_still_imports_under_its_own_label(
        self, connected_vanta, install_client
    ) -> None:
        """The workspace's own copy of SOC 2 must not block the synced one."""
        ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="SOC 2",
            source=ControlCatalog.Source.BUILTIN,
        )
        install_client([SOC2], {"fw_soc2": [_control("c_one", "CC1.1", "Control environment", "Security")]}, {})

        sync(connected_vanta)

        synced = ControlCatalog.objects.get(team=connected_vanta.team, source=ControlCatalog.Source.VANTA)
        assert synced.external_id == "fw_soc2"
        assert synced.version == "fw_soc2"


class TestAControlKeepsItsHistoryWhenVantaRenamesTheCode:
    """The code a reader recognises is a label, not identity.

    `control_id` is the framework's own code, and Vanta can change it. Keying
    the row on it made a renamed control a new row, which the prune in the same
    pass then deleted, taking the control's statuses and its whole status log
    with it. `external_id` is Vanta's id and does not move.
    """

    def test_a_renamed_code_updates_the_row_it_already_had(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)
        original = Control.objects.get(catalog__source=ControlCatalog.Source.VANTA, external_id="c1")

        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.2", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        controls = list(Control.objects.filter(catalog__source=ControlCatalog.Source.VANTA))
        assert len(controls) == 1
        assert controls[0].id == original.id
        assert controls[0].control_id == "CC1.2"

    def test_the_status_and_its_history_survive_the_rename(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "IN_PROGRESS"}},
        )
        sync(connected_vanta)

        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.2", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        control = Control.objects.get(catalog__source=ControlCatalog.Source.VANTA, external_id="c1")
        logs = list(ControlStatusLog.objects.filter(control=control).order_by("created_at"))
        assert [(log.old_status, log.new_status) for log in logs] == [
            ("", ControlStatus.Status.PARTIAL),
            (ControlStatus.Status.PARTIAL, ControlStatus.Status.COMPLIANT),
        ]

    def test_a_rename_onto_a_code_already_taken_keeps_both_rows(self, connected_vanta, install_client) -> None:
        """(catalog, control_id) is unique, so a collision must not fail the sync."""
        install_client(
            [SOC2],
            {
                "fw_soc2": [
                    _control("c1", "CC1.1", "Control environment", "Security"),
                    _control("c2", "CC1.2", "Board oversight", "Security"),
                ]
            },
            {"c1": {"status": "COMPLETED"}, "c2": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        install_client(
            [SOC2],
            {
                "fw_soc2": [
                    _control("c1", "CC1.2", "Control environment", "Security"),
                    _control("c2", "CC1.2", "Board oversight", "Security"),
                ]
            },
            {"c1": {"status": "COMPLETED"}, "c2": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        assert Control.objects.filter(catalog__source=ControlCatalog.Source.VANTA).count() == 2


class TestAReconnectStopsTheRunItReplaced:
    """A sync is minutes long, so the account can change under it."""

    def test_a_superseded_run_does_not_retire_frameworks(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)
        ControlCatalog.objects.filter(team=connected_vanta.team).update(is_published=True)

        # Vanta now answers with a different programme, which would normally
        # retire SOC 2. The reconnect lands first.
        install_client([ISO], {"fw_iso": [_control("c9", "A.5.1", "Policies", "Org")]}, {"c9": {"status": "COMPLETED"}})
        Integration.objects.filter(pk=connected_vanta.pk).update(connected_at=timezone.now())

        result = sync(connected_vanta)

        assert not result.ok
        assert ControlCatalog.objects.get(external_id="fw_soc2").is_published is True

    def test_a_current_run_still_retires(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)
        ControlCatalog.objects.filter(team=connected_vanta.team).update(is_published=True)

        install_client([ISO], {"fw_iso": [_control("c9", "A.5.1", "Policies", "Org")]}, {"c9": {"status": "COMPLETED"}})
        result = sync(connected_vanta)

        assert result.ok
        assert ControlCatalog.objects.get(external_id="fw_soc2").is_published is False


class TestWhatVantaDropsDoesNotTakeSomebodyElsesDecisionWithIt:
    """The sync never writes product scope, and must not delete it either.

    Deleting a Control cascades its statuses, so pruning a control Vanta
    stopped listing took any product override on it, and that override's
    history, with no trace.
    """

    def _product(self, team):
        from sbomify.apps.core.models import Product

        return Product.objects.create(team=team, name="Widget")

    def test_a_control_with_a_product_override_is_kept(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {
                "fw_soc2": [
                    _control("c1", "CC1.1", "Control environment", "Security"),
                    _control("c2", "CC1.2", "Board", "Security"),
                ]
            },
            {"c1": {"status": "COMPLETED"}, "c2": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)
        kept = Control.objects.get(catalog__source=ControlCatalog.Source.VANTA, external_id="c2")
        ControlStatus.objects.create(
            control=kept, product=self._product(connected_vanta.team), status=ControlStatus.Status.COMPLIANT
        )

        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        assert Control.objects.filter(pk=kept.pk).exists()
        assert ControlStatus.objects.filter(control=kept, product__isnull=False).exists()

    def test_its_stale_workspace_status_goes(self, connected_vanta, install_client) -> None:
        """Vanta was answering for that one, and it is no longer answering."""
        install_client(
            [SOC2],
            {
                "fw_soc2": [
                    _control("c1", "CC1.1", "Control environment", "Security"),
                    _control("c2", "CC1.2", "Board", "Security"),
                ]
            },
            {"c1": {"status": "COMPLETED"}, "c2": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)
        kept = Control.objects.get(catalog__source=ControlCatalog.Source.VANTA, external_id="c2")
        ControlStatus.objects.create(
            control=kept, product=self._product(connected_vanta.team), status=ControlStatus.Status.COMPLIANT
        )

        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        assert Control.objects.filter(pk=kept.pk).exists()
        assert not ControlStatus.objects.filter(control=kept, product__isnull=True).exists()

    def test_a_control_nobody_overrode_is_still_deleted(self, connected_vanta, install_client) -> None:
        install_client(
            [SOC2],
            {
                "fw_soc2": [
                    _control("c1", "CC1.1", "Control environment", "Security"),
                    _control("c2", "CC1.2", "Board", "Security"),
                ]
            },
            {"c1": {"status": "COMPLETED"}, "c2": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        install_client(
            [SOC2],
            {"fw_soc2": [_control("c1", "CC1.1", "Control environment", "Security")]},
            {"c1": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        assert not Control.objects.filter(catalog__source=ControlCatalog.Source.VANTA, external_id="c2").exists()


class TestARecreatedControlDoesNotInheritTheOldOne:
    def test_a_new_control_under_a_used_code_takes_a_label_of_its_own(self, connected_vanta, install_client) -> None:
        """Vanta deleting and recreating under one code must not reassign identity."""
        install_client(
            [SOC2],
            {"fw_soc2": [_control("c_old", "CC1.1", "Control environment", "Security")]},
            {"c_old": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)
        old = Control.objects.get(catalog__source=ControlCatalog.Source.VANTA, external_id="c_old")

        # Same code, different upstream id, and the old one still listed so the
        # collision is live rather than resolved by the prune.
        install_client(
            [SOC2],
            {
                "fw_soc2": [
                    # New one first: processed before the old is renamed off
                    # CC1.1, so the collision is live rather than already gone.
                    _control("c_new", "CC1.1", "Board oversight", "Security"),
                    _control("c_old", "CC9.9", "Control environment", "Security"),
                ]
            },
            {"c_old": {"status": "COMPLETED"}, "c_new": {"status": "COMPLETED"}},
        )
        sync(connected_vanta)

        old.refresh_from_db()
        assert old.external_id == "c_old"
        new = Control.objects.get(catalog__source=ControlCatalog.Source.VANTA, external_id="c_new")
        assert new.pk != old.pk


def _builtin(team, name: str, codes: list[str]) -> ControlCatalog:
    """The workspace's own copy of a framework, as activating a built-in one leaves it."""
    catalog = ControlCatalog.objects.create(team=team, name=name, version="2024", source=ControlCatalog.Source.BUILTIN)
    for order, code in enumerate(codes):
        Control.objects.create(catalog=catalog, group="Security", control_id=code, title=code, sort_order=order)
    return catalog


def _requirement(code: str | None, *control_ids: str) -> dict[str, Any]:
    return {"id": f"req_{code}", "name": code or "", "shorthand": code, "controlIds": list(control_ids)}


class TestLinkingToTheWorkspacesOwnFramework:
    """A synced framework is linked to the built-in copy of the same framework."""

    @pytest.fixture
    def soc2_account(self, install_client):
        fake = install_client(
            [SOC2],
            {
                "fw_soc2": [
                    _control("v_access", "ACC-1", "Access reviews", "Access"),
                    _control("v_mfa", "ACC-2", "MFA enforced", "Access"),
                    _control("v_policy", "POL-1", "Security policy", "Governance"),
                ]
            },
            {"v_access": {"status": "COMPLETED"}, "v_mfa": {"status": "IN_PROGRESS"}, "v_policy": {}},
        )
        fake.requirements["fw_soc2"] = [
            _requirement("CC6.1", "v_access", "v_mfa"),
            _requirement("CC6.2", "v_access"),
            _requirement("CC1.1", "v_policy"),
            _requirement("CC9.9", "v_policy"),
        ]
        return fake

    def _links(self, team) -> set[tuple[str, str]]:
        from sbomify.apps.controls.models import ControlMapping

        return set(
            ControlMapping.objects.filter(source_control__catalog__team=team, notes=vanta_sync.LINK_NOTE).values_list(
                "source_control__external_id", "target_control__control_id"
            )
        )

    def test_vanta_controls_are_linked_to_the_requirements_they_cover(self, connected_vanta, soc2_account) -> None:
        _builtin(connected_vanta.team, "SOC 2 Type II", ["CC1.1", "CC6.1", "CC6.2", "CC6.3"])

        result = sync(connected_vanta)

        assert self._links(connected_vanta.team) == {
            ("v_access", "CC6.1"),
            ("v_mfa", "CC6.1"),
            ("v_access", "CC6.2"),
            ("v_policy", "CC1.1"),
        }
        # Three of the workspace's controls are covered; CC6.3 is not, and
        # CC9.9 is not in the workspace's catalogue at all.
        assert result.value["controls_linked"] == 3

    def test_linking_writes_no_status_into_the_workspaces_framework(self, connected_vanta, soc2_account) -> None:
        builtin = _builtin(connected_vanta.team, "SOC 2 Type II", ["CC1.1", "CC6.1", "CC6.2"])

        sync(connected_vanta)

        assert not ControlStatus.objects.filter(control__catalog=builtin).exists()

    def test_nothing_is_linked_without_a_matching_framework(self, connected_vanta, soc2_account) -> None:
        _builtin(connected_vanta.team, "NIST SP 800-53", ["AC-1", "AC-2", "AC-3"])

        result = sync(connected_vanta)

        assert self._links(connected_vanta.team) == set()
        assert result.value["controls_linked"] == 0

    def test_a_coincidental_overlap_is_not_a_match(self, connected_vanta, install_client) -> None:
        """Short codes like "1.1" collide between unrelated frameworks."""
        fake = install_client([SOC2], {"fw_soc2": [_control("v1", "X-1", "One", "General")]}, {})
        fake.requirements["fw_soc2"] = [_requirement(f"{n}.1", "v1") for n in range(1, 11)]
        _builtin(connected_vanta.team, "CIS Controls v8", ["1.1", "2.1", "99.1"])

        sync(connected_vanta)

        assert self._links(connected_vanta.team) == set()

    def test_iso_annex_codes_match_with_or_without_the_prefix(self, connected_vanta, install_client) -> None:
        fake = install_client([ISO], {"fw_iso": [_control("v_iso", "ISO-1", "Policies", "Governance")]}, {})
        fake.requirements["fw_iso"] = [_requirement(code, "v_iso") for code in ("5.1", "5.2", "5.3")]
        _builtin(connected_vanta.team, "ISO 27001:2022", ["A.5.1", "A.5.2", "A.5.3", "A.5.4"])

        sync(connected_vanta)

        assert self._links(connected_vanta.team) == {("v_iso", "A.5.1"), ("v_iso", "A.5.2"), ("v_iso", "A.5.3")}

    def test_a_resync_replaces_links_vanta_no_longer_makes(self, connected_vanta, soc2_account) -> None:
        _builtin(connected_vanta.team, "SOC 2 Type II", ["CC1.1", "CC6.1", "CC6.2"])
        sync(connected_vanta)

        soc2_account.requirements["fw_soc2"] = [
            _requirement("CC6.1", "v_access"),
            _requirement("CC6.2", "v_access"),
            _requirement("CC1.1", "v_policy"),
        ]
        sync(connected_vanta)

        assert ("v_mfa", "CC6.1") not in self._links(connected_vanta.team)
        assert ("v_access", "CC6.1") in self._links(connected_vanta.team)

    def test_an_unreadable_answer_keeps_the_last_links(self, connected_vanta, soc2_account) -> None:
        _builtin(connected_vanta.team, "SOC 2 Type II", ["CC1.1", "CC6.1", "CC6.2"])
        sync(connected_vanta)
        before = self._links(connected_vanta.team)

        for unreadable in (None, [], [_requirement(None, "v_access")]):
            soc2_account.requirements["fw_soc2"] = unreadable
            result = sync(connected_vanta)

            assert self._links(connected_vanta.team) == before
            assert result.value["controls_linked"] == 3

    def test_a_mapping_made_by_hand_survives_a_sync(self, connected_vanta, soc2_account) -> None:
        from sbomify.apps.controls.models import ControlMapping

        builtin = _builtin(connected_vanta.team, "SOC 2 Type II", ["CC1.1", "CC6.1", "CC6.2", "CC6.3"])
        sync(connected_vanta)
        source = Control.objects.get(catalog__source=ControlCatalog.Source.VANTA, external_id="v_policy")
        ControlMapping.objects.create(
            source_control=source,
            target_control=builtin.controls.get(control_id="CC6.3"),
            relation_type=ControlMapping.RelationType.PARTIAL,
            notes="Our auditor's call",
        )

        soc2_account.requirements["fw_soc2"] = [_requirement("CC6.1", "v_access"), _requirement("CC6.2", "v_access")]
        soc2_account.requirements["fw_soc2"].append(_requirement("CC1.1", "v_access"))
        sync(connected_vanta)

        assert ControlMapping.objects.filter(notes="Our auditor's call").exists()

    def test_the_integrations_card_says_what_is_linked(self, connected_vanta, soc2_account) -> None:
        from sbomify.apps.integrations.services import connections

        _builtin(connected_vanta.team, "SOC 2 Type II", ["CC1.1", "CC6.1", "CC6.2", "CC6.3"])
        sync(connected_vanta)

        card = connections.provider_cards(connected_vanta.team)[0]

        assert card["catalogs"][0]["linked_to"] == {"name": "SOC 2 Type II", "linked": 3, "total": 4}
