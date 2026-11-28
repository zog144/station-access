"""Durable canonical protocol state; all payloads are synthetic."""
import json
import time
from pathlib import Path
import pytest
from zog.host_identify import credential_delivery as cd, signatures
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

pytestmark = pytest.mark.django_db(transaction=True)
ROOT = Path(__file__).resolve().parents[2]
V = json.loads((ROOT / "tests/host_registry/fixtures/credential-delivery-v1-vector.json").read_text())


def setup():
    from zog.station_access.host_registry.models import SecurityGate
    from zog.station_access.host_registry import credential_v1_state as service
    SecurityGate.objects.get_or_create(pk=1)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(V["host_seed_hex"]))
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(V["authority_seed_hex"]))
    now = int(time.time())
    auth = dict(V["authorization"], approved_at=now-10, expires_at=now+3600)
    req = dict(V["request"], created_at=now, expires_at=now+60)
    delivery = dict(V["delivery"], issued_at=now, expires_at=now+60)
    return service, key, signing_key, now, auth, req, delivery


def send(key, value, path, nonce):
    return signatures.sign(
        V["origin"] + path, cd.canonical(value), key, value["host_id"], nonce=nonce)


def test_pending_then_delivered_reboot_and_receipt():
    from zog.station_access.host_registry.models import HttpsCredentialV1Ledger, HttpsCredentialV1Operation
    service, key, signing_key, now, auth, request, delivery = setup()
    signed = send(key, request, V["request_path"], "A"*24)
    request_id = service.request_admit(
        auth=auth, url=signed.url, headers=dict(signed.headers), body=signed.body,
        host_key=key.public_key(), origin=V["origin"], now=now)
    with pytest.raises(ValueError):
        service.request_admit(
            auth=auth, url=signed.url, headers=dict(signed.headers), body=signed.body,
            host_key=key.public_key(), origin=V["origin"], now=now)
    response = service.delivery_commit(
        auth=auth, request_id=request_id, value=delivery, signing_key=signing_key, now=now)
    cd.verify_delivery(json.loads(response), signing_key.public_key(), request, auth, now=now)
    assert HttpsCredentialV1Ledger.objects.get().state["requests"][-1]["status"] == "delivered"
    operation = HttpsCredentialV1Operation.objects.get()
    assert "secret" not in operation.delivery_metadata
    assert delivery["secret"] not in json.dumps(operation.delivery_metadata)
    receipt = {"schema":cd.RECEIPT_SCHEMA,
        **{k:request[k] for k in ("host_id","host_fingerprint","installation_id",
            "state_volume_id","registry_id","consumer","purpose","credential_id",
            "credential_revision","authorization_id","authorization_revision","request_id")},
        "delivery_id":delivery["delivery_id"],"receipt_id":"00000000-0000-4000-8000-000000000007",
        "outcome":"installed","installed_at":now}
    signed_receipt = send(key, receipt, V["receipt_path"], "B"*24)
    assert service.receipt_commit(
        auth=auth, url=signed_receipt.url, headers=dict(signed_receipt.headers),
        body=signed_receipt.body, host_key=key.public_key(),
        origin=V["origin"], now=now) == receipt["receipt_id"]
    assert HttpsCredentialV1Ledger.objects.get().state["requests"][-1]["status"] == "installed"


def test_signed_revocation_highwater():
    from zog.station_access.host_registry.models import HttpsCredentialV1Ledger
    service, _, _, now, auth, _, _ = setup()
    assert service.reconcile_authorization(auth) == ("approved", 2)
    newer = dict(auth, revision=3, status="revoked", revoked_at=now)
    assert service.reconcile_authorization(newer) == ("revoked", 3)
    assert HttpsCredentialV1Ledger.objects.get().state["authorization_status"] == "revoked"
    with pytest.raises(cd.CredentialProtocolError):
        service.reconcile_authorization(auth)


def test_delivered_unreceipted_blocks_second_request_and_requires_rotation():
    from zog.station_access.host_registry.models import HttpsCredentialV1Ledger
    service, key, signing_key, now, auth, request, delivery = setup()
    first = send(key, request, V["request_path"], "C"*24)
    service.request_admit(
        auth=auth, url=first.url, headers=dict(first.headers), body=first.body,
        host_key=key.public_key(), origin=V["origin"], now=now)
    service.delivery_commit(
        auth=auth, request_id=request["request_id"], value=delivery,
        signing_key=signing_key, now=now)
    second = dict(request, request_id="00000000-0000-4000-8000-000000000099")
    second_http = send(key, second, V["request_path"], "D"*24)
    with pytest.raises(cd.CredentialProtocolError):
        service.request_admit(
            auth=auth, url=second_http.url, headers=dict(second_http.headers),
            body=second_http.body, host_key=key.public_key(), origin=V["origin"],
            now=now)
    cancel = {
        "schema": cd.CANCEL_SCHEMA,
        **{k: request[k] for k in (
            "host_id", "host_fingerprint", "installation_id", "state_volume_id",
            "registry_id", "consumer", "purpose", "credential_id",
            "credential_revision", "authorization_id",
            "authorization_revision", "request_id")},
        "cancel_id": "00000000-0000-4000-8000-000000000008",
        "reason": "interruption-recovery", "created_at": now,
        "expires_at": now + 60}
    cancelled = send(key, cancel, V["cancel_path"], "E"*24)
    assert service.cancel_commit(
        auth=auth, url=cancelled.url, headers=dict(cancelled.headers),
        body=cancelled.body, host_key=key.public_key(),
        origin=V["origin"], now=now) is True
    current = HttpsCredentialV1Ledger.objects.get().state
    assert current["requests"][-1]["status"] == "cancelled-after-delivery"
    assert current["rotation_required"] is True
    with pytest.raises(cd.CredentialProtocolError):
        service.request_admit(
            auth=auth, url=second_http.url, headers=dict(second_http.headers),
            body=second_http.body, host_key=key.public_key(), origin=V["origin"],
            now=now)


def test_canonical_wsgi_remains_disabled_and_browser_routes_are_denied():
    from io import BytesIO
    from unittest.mock import patch
    from zog.station_access import credential_v1_https_ingress as ingress
    headers = []
    environ = {
        "REQUEST_METHOD": "POST", "PATH_INFO": V["request_path"],
        "QUERY_STRING": "", "wsgi.url_scheme": "https",
        "CONTENT_TYPE": "application/json", "CONTENT_LENGTH": "2",
        "wsgi.input": BytesIO(b"{}")}
    with patch.object(ingress, "relay", side_effect=AssertionError("unexpected relay")):
        assert b"".join(ingress.application(
            environ, lambda status, hdrs: headers.append(status))) == b""
        assert headers[-1] == "403 Forbidden"
        environ["PATH_INFO"] = "/api/hosts/"
        assert b"".join(ingress.application(
            environ, lambda status, hdrs: headers.append(status))) == b""
        assert headers[-1] == "403 Forbidden"


def test_expired_pending_request_cannot_be_signed_later():
    service, key, signing_key, now, auth, request, delivery = setup()
    original = send(key, request, V["request_path"], "F"*24)
    service.request_admit(
        auth=auth, url=original.url, headers=dict(original.headers),
        body=original.body, host_key=key.public_key(), origin=V["origin"],
        now=now)
    with pytest.raises(ValueError, match="request-expired"):
        service.delivery_commit(
            auth=auth, request_id=request["request_id"], value=delivery,
            signing_key=signing_key, now=now+61)


def test_same_revision_authority_envelope_change_is_rejected():
    service, key, signing_key, now, auth, request, delivery = setup()
    assert service.reconcile_authorization(auth) == ("approved", 2)
    changed = dict(auth, expires_at=auth["expires_at"] + 60)
    with pytest.raises(ValueError, match="same-revision-authorization-substituted"):
        service.reconcile_authorization(changed)
    # A newer signed revision is accepted by the shared state machine.
    advanced = dict(changed, revision=3)
    assert service.reconcile_authorization(advanced) == ("approved", 3)


def test_root_broker_emits_signed_delivery_only_after_durable_commit():
    from unittest.mock import patch
    from django.test import override_settings
    from zog.station_access.host_registry import credential_v1_authority as server
    from zog.station_access.host_registry.models import HttpsCredentialV1Ledger
    service, key, signing_key, now, auth, request, delivery = setup()
    grant = {"authorization_id": "a"*64}
    signed_req = send(key, request, V["request_path"], "G"*24)
    synthetic = b"SYNTHETIC_TEST_ONLY_TOKEN"
    with override_settings(
            HOST_CREDENTIAL_V1_BROKER_ENABLED=True,
            HOST_CREDENTIAL_V1_LIVE_ENABLED=True,
            HOST_IDENTITY_ORIGIN=V["origin"]), \
         patch.object(server.os, "geteuid", return_value=0), \
         patch.object(server, "_context",
                      return_value=(grant, auth, signing_key, key.public_key())), \
         patch.object(server.legacy, "_read_local_token",
                      return_value=synthetic):
        status, data = server.handle(
            V["request_path"],
            dict(signed_req.headers), signed_req.body)
        assert status == 200
        proof = json.loads(data)
        assert cd.verify_delivery(
            proof, signing_key.public_key(), request, auth)["request_id"] == request["request_id"]
        assert proof["delivery"]["secret"] == __import__("base64").b64encode(synthetic).decode()
        assert HttpsCredentialV1Ledger.objects.get().state["requests"][-1]["status"] == "delivered"
        assert synthetic.decode() not in json.dumps(HttpsCredentialV1Ledger.objects.get().state)


def test_changed_root_policy_aborts_before_delivery_commit():
    from zog.station_access.host_registry.models import (
        HttpsCredentialV1Ledger, HttpsCredentialV1Operation)
    service, key, signing_key, now, auth, request, delivery = setup()
    wire = send(key, request, V["request_path"], "H"*24)
    service.request_admit(
        auth=auth, url=wire.url, headers=dict(wire.headers), body=wire.body,
        host_key=key.public_key(), origin=V["origin"], now=now)
    def revoked():
        raise ValueError("protected-policy-changed")
    with pytest.raises(ValueError, match="protected-policy-changed"):
        service.delivery_commit(
            auth=auth, request_id=request["request_id"], value=delivery,
            signing_key=signing_key, now=now, before_commit=revoked)
    assert HttpsCredentialV1Ledger.objects.get().state["requests"][-1]["status"] == "pending"
    assert HttpsCredentialV1Operation.objects.get().delivery_metadata == {}


@pytest.mark.parametrize("terminal", ["receipt", "cancel-delivered", "cancel-pending"])
@pytest.mark.parametrize("lost_at", ["before-commit", "after-commit"])
def test_lost_terminal_ack_converges_without_second_secret_release(terminal, lost_at):
    """Exercise the actual authority handler, SecurityGate, ORM and replay DB.

    Only protected identity admission and the local vault reader are simulated.
    An exception after the real ledger save but inside the atomic writer models
    rollback; discarding a successful 204 models a lost reply after commit.
    Neither case is a native reboot or a live HTTPS transport test.
    """
    import base64
    from unittest.mock import patch
    from django.test import override_settings
    from zog.station_access.host_registry import credential_v1_authority as server
    from zog.station_access.host_registry.models import (
        HttpsCredentialV1Ledger, HttpsCredentialV1Operation, ReplayRecord)

    service, key, signing_key, now, auth, request, _ = setup()
    grant = {"authorization_id": "a"*64}
    synthetic = b"SYNTHETIC_ACK_RECOVERY_ONLY"
    fingerprint = request["host_fingerprint"]
    pending_only = terminal == "cancel-pending"
    returned_deliveries = []

    def call(value, path, nonce):
        signed = send(key, value, path, nonce)
        return server.handle(path, dict(signed.headers), signed.body)

    def snapshot():
        # Requery durable rows rather than relying on in-memory ledger objects.
        ledger = HttpsCredentialV1Ledger.objects.get()
        operation = HttpsCredentialV1Operation.objects.get()
        assert str(operation.request_id) == request["request_id"]
        assert HttpsCredentialV1Ledger.objects.count() == 1
        assert HttpsCredentialV1Operation.objects.count() == 1
        assert len(ledger.state["requests"]) == 1
        stored = json.dumps([ledger.state, operation.request, operation.delivery_metadata])
        assert synthetic.decode() not in stored
        assert base64.b64encode(synthetic).decode() not in stored
        assert "secret" not in operation.delivery_metadata
        return ledger.state, operation.delivery_metadata

    with override_settings(
            HOST_CREDENTIAL_V1_BROKER_ENABLED=True,
            HOST_CREDENTIAL_V1_LIVE_ENABLED=True,
            HOST_IDENTITY_ORIGIN=V["origin"]), \
         patch.object(server.os, "geteuid", return_value=0), \
         patch.object(server, "_context",
                      return_value=(grant, auth, signing_key, key.public_key())), \
         patch.object(server.legacy, "_read_local_token",
                      return_value=synthetic) as reader:
        if pending_only:
            # The request was reserved, but no signed delivery was committed.
            reader.side_effect = OSError("synthetic vault interruption")
            with pytest.raises(OSError, match="synthetic vault interruption"):
                call(request, V["request_path"], "J"*24)
            reader.side_effect = None
            assert snapshot()[0]["requests"][0]["status"] == "pending"
            assert snapshot()[1] == {}
        else:
            status, body = call(request, V["request_path"], "J"*24)
            assert status == 200
            returned_deliveries.append(body)
            delivery = cd.verify_delivery(
                json.loads(body), signing_key.public_key(), request, auth)
            assert cd.secret_bytes(delivery) == synthetic
            assert snapshot()[0]["requests"][0]["status"] == "delivered"

        # A fresh signature cannot turn the same delivery request into another
        # vault read or signed secret response, even before acknowledgement.
        with pytest.raises(ValueError, match="request-already-recorded"):
            call(request, V["request_path"], "K"*24)
        reader.assert_called_once_with(grant["authorization_id"])
        initial = snapshot()

        common = {
            **cd.binding(request),
            **{k: request[k] for k in (
                "credential_revision", "authorization_id",
                "authorization_revision", "request_id")},
        }
        if terminal == "receipt":
            path = V["receipt_path"]
            id_field = "receipt_id"
            expected_status = "installed"
            message = {
                **common, "schema": cd.RECEIPT_SCHEMA,
                "delivery_id": delivery["delivery_id"],
                id_field: "00000000-0000-4000-8000-000000000007",
                "outcome": "installed", "installed_at": delivery["issued_at"],
            }
        else:
            path = V["cancel_path"]
            id_field = "cancel_id"
            expected_status = "cancelled" if pending_only else "cancelled-after-delivery"
            created = int(time.time())
            message = {
                **common, "schema": cd.CANCEL_SCHEMA,
                id_field: "00000000-0000-4000-8000-000000000008",
                "reason": "interruption-recovery",
                "created_at": created, "expires_at": created + 60,
            }

        if lost_at == "before-commit":
            real_save = service._save

            def interrupted(*args, **kwargs):
                real_save(*args, **kwargs)
                raise RuntimeError("synthetic interruption before commit")

            with patch.object(service, "_save", side_effect=interrupted):
                with pytest.raises(RuntimeError, match="before commit"):
                    call(message, path, "L"*24)
            assert snapshot() == initial
            assert not ReplayRecord.objects.filter(
                fingerprint=fingerprint, nonce="L"*24).exists()
        else:
            # The caller never receives this successful acknowledgement.
            assert call(message, path, "L"*24) == (204, b"")
            assert ReplayRecord.objects.filter(
                fingerprint=fingerprint, nonce="L"*24).exists()
            assert snapshot()[0]["requests"][0]["status"] == expected_status

        # Recovery is the SAME canonical message with a fresh HTTP signature.
        assert call(message, path, "M"*24) == (204, b"")
        durable = snapshot()
        row = durable[0]["requests"][0]
        assert row["status"] == expected_status
        assert row[id_field] == message[id_field]
        assert durable[0]["rotation_required"] is (terminal == "cancel-delivered")

        # Another acknowledgement loss also converges to the same outcome.
        assert call(message, path, "N"*24) == (204, b"")
        assert snapshot() == durable
        assert ReplayRecord.objects.filter(
            fingerprint=fingerprint, nonce__in=["M"*24, "N"*24]).count() == 2

        # Already consumed HTTP nonce and conflicting terminal UUID both fail.
        with pytest.raises(ValueError, match="Replayed request"):
            call(message, path, "N"*24)
        conflict = dict(message, **{
            id_field: "00000000-0000-4000-8000-000000000099"})
        with pytest.raises(cd.CredentialProtocolError):
            call(conflict, path, "O"*24)
        assert not ReplayRecord.objects.filter(
            fingerprint=fingerprint, nonce="O"*24).exists()
        assert snapshot() == durable

        # The terminal acknowledgement does not authorize any repeat delivery.
        with pytest.raises(ValueError, match="request-already-recorded"):
            call(request, V["request_path"], "P"*24)
        if not pending_only:
            other = dict(request, request_id="00000000-0000-4000-8000-000000000098")
            with pytest.raises(cd.CredentialProtocolError):
                call(other, V["request_path"], "Q"*24)
        assert snapshot() == durable
        reader.assert_called_once_with(grant["authorization_id"])
        assert len(returned_deliveries) == (0 if pending_only else 1)


@pytest.mark.parametrize("lost_at", ["before-commit", "after-commit"])
@pytest.mark.parametrize("revoked", [False, True])
def test_receiver_expired_cancel_against_django(tmp_path, monkeypatch, lost_at, revoked):
    """Actual receiver, signed HTTP messages and Django transaction, synthetic transport."""
    import base64
    from contextlib import nullcontext
    from unittest.mock import Mock
    from django.test import override_settings
    from zog.root_control import issuer_https_receiver as receiver
    from zog.root_control.issuer_receipt_common import CredentialReceiptDenied
    from zog.station_access.host_registry import credential_v1_authority as server
    from zog.station_access.host_registry.models import (
        HttpsCredentialV1Ledger, HttpsCredentialV1Operation, ReplayRecord)

    service, host, ca, now, auth, _, delivery = setup()
    synthetic = cd.secret_bytes(delivery)
    grant = {"authorization_id": "e"*64}
    project = receiver.Project(tmp_path / "project")
    project.path.mkdir()
    (tmp_path / "https-receipts").mkdir()
    profile = {
        "schema": receiver.PROFILE_SCHEMA, "project": str(project.path),
        "https_origin": V["origin"],
        "tls_authority_pin_sha256": "a"*64,
        "station_signer_pin_sha256": "b"*64,
        "credential_authority_pin_sha256": "c"*64,
        "owner_authority_sha256": "d"*64,
        **{k: auth[k] for k in (
            "host_id", "host_fingerprint", "installation_id", "state_volume_id",
            "registry_id", "credential_revision")},
        "authorization_id": grant["authorization_id"],
        "assignment_id": "00000000-0000-4000-8000-000000000011",
        "assignment_revision": 3, "receipt_sha256": "f"*64,
        "purpose": receiver.PURPOSE, "delivery_credential_id": auth["credential_id"],
        "credential_authorization_id": auth["authorization_id"],
        "credential_authorization_revision": auth["revision"],
        "grant_id": "1"*32, "storage_id": "2"*32, "consumer_uid": 24321,
    }
    local = {"credential_id": "00000000-0000-4000-8000-000000000012",
             "policy_sha256": "3"*64}
    signed_auth = cd.canonical(cd.sign_authorization(auth, ca))
    monkeypatch.setattr(receiver.credentials, "AUTH_ROOT", tmp_path)
    monkeypatch.setattr(receiver.credentials, "_require_root", lambda: None)
    monkeypatch.setattr(receiver.credentials, "_check_root_directory", lambda *_: None)
    monkeypatch.setattr(receiver.credentials, "_check_lock_info", lambda *_: None)
    monkeypatch.setattr(receiver.credentials, "_locked", lambda *_: nullcontext())
    monkeypatch.setattr(receiver, "_root_regular", lambda path, **kw:
        signed_auth if Path(path) == receiver._signed_authorization_path(project)
        else Path(path).read_bytes())
    monkeypatch.setattr(receiver, "_profile", lambda proj: dict(profile))
    monkeypatch.setattr(receiver, "_approval", lambda proj, p: (grant["authorization_id"], local))
    monkeypatch.setattr(receiver, "_authority_key", lambda p: ca.public_key())
    assert receiver.LIVE_NETWORK_ACTIVATION is False
    monkeypatch.setattr(receiver, "LIVE_NETWORK_ACTIVATION", True)
    installer = Mock(side_effect=AssertionError("unexpected credential install"))
    monkeypatch.setattr(receiver.credentials, "install_from_fd", installer)
    reader = Mock(return_value=synthetic)
    monkeypatch.setattr(server.legacy, "_read_local_token", reader)
    monkeypatch.setattr(server.os, "geteuid", lambda: 0)
    # Keep real station _context and its approved-status gate. Simulate
    # protected file admission with independently signed synthetic authority.
    station_auth = dict(auth)
    def station_identity():
        verified = cd.verify_authorization(
            cd.sign_authorization(station_auth, ca), ca.public_key(),
            expected_issuer=V["origin"], expected_binding=cd.binding(auth))
        return grant, verified, ca
    monkeypatch.setattr(server, "_identity_and_authorization", station_identity)
    monkeypatch.setattr(server, "_current", lambda g, a: host.public_key())

    delivery_responses, posts = [], []
    loss = lost_at
    def snapshot():
        ledger = HttpsCredentialV1Ledger.objects.get()
        operation = HttpsCredentialV1Operation.objects.get()
        assert HttpsCredentialV1Ledger.objects.count() == HttpsCredentialV1Operation.objects.count() == 1
        assert len(ledger.state["requests"]) == 1
        stored = json.dumps([ledger.state, operation.request, operation.delivery_metadata])
        assert synthetic.decode() not in stored
        assert base64.b64encode(synthetic).decode() not in stored
        return ledger.state, operation.delivery_metadata

    def transport(prepared, p, *, expected_status):
        route = prepared.url.removeprefix(V["origin"])
        headers, body = dict(prepared.headers), prepared.body
        assert prepared.method == "POST"
        if route == receiver.PATH:
            assert expected_status == 200
            status, response = server.handle(route, headers, body)
            assert status == 200
            delivery_responses.append(response)
            assert snapshot()[0]["requests"][0]["status"] == "delivered"
            raise OSError("synthetic delivery reply lost")
        assert route == receiver.CANCEL_PATH and expected_status == 204
        value = json.loads(body)
        nonce, _ = signatures.verify(prepared.url, "POST", headers, body,
                                     host.public_key(), value["host_id"])
        posts.append((value, nonce))
        if loss == "before-commit":
            real_save = service._save
            def interrupt(*args, **kw):
                real_save(*args, **kw)
                raise OSError("synthetic cancellation rollback")
            with monkeypatch.context() as m:
                m.setattr(service, "_save", interrupt)
                server.handle(route, headers, body)
            raise AssertionError("expected rollback")
        status, response = server.handle(route, headers, body)
        assert (status, response) == (204, b"")
        if loss == "after-commit":
            raise OSError("synthetic cancellation acknowledgement lost")
        return response

    kwargs = dict(private_identity=host, transport=transport,
                  admission={"status": "protected-source-preflight-only",
                             "native_https_accepted": True, "owner": {"status": "retained"}})
    with override_settings(HOST_CREDENTIAL_V1_BROKER_ENABLED=True,
                           HOST_CREDENTIAL_V1_LIVE_ENABLED=True,
                           HOST_IDENTITY_ORIGIN=V["origin"]):
        with pytest.raises(CredentialReceiptDenied):
            receiver.receive_and_install(project.path, **kwargs)
        assert len(delivery_responses) == 1
        with pytest.raises(CredentialReceiptDenied):
            receiver.cancel_pending(project.path, **kwargs)
        original = receiver._operation(project)
        assert original["phase"] == "cancelled" and not original["acknowledged"]
        request_id = original["request"]["request_id"]
        cancel = original["ack_payload"]
        first_nonce = posts[0][1]
        before = snapshot()
        assert before[0]["requests"][0]["status"] == (
            "delivered" if lost_at == "before-commit" else "cancelled-after-delivery")
        assert ReplayRecord.objects.filter(nonce=first_nonce).exists() == (
            lost_at == "after-commit")
        # Advance protocol wall clock past validity plus skew, without sleeping.
        moment = cancel["expires_at"] + 120
        monkeypatch.setattr(time, "time", lambda: moment)
        expired = send(host, cancel, V["cancel_path"], "Z"*24)
        with pytest.raises(cd.CredentialProtocolError, match="invalid-cancel-lifetime"):
            server.handle(V["cancel_path"], dict(expired.headers), expired.body)
        assert snapshot() == before
        assert not ReplayRecord.objects.filter(nonce="Z"*24).exists()
        loss = None

        if revoked:
            station_auth.update(revision=auth["revision"]+1, status="revoked",
                                revoked_at=moment)
            assert service.reconcile_authorization(station_auth) == ("revoked", station_auth["revision"])
            durable = snapshot()
            with pytest.raises(CredentialReceiptDenied):
                receiver.recover_acknowledgement(project.path, request_id=request_id, **kwargs)
            assert snapshot() == durable
            assert not receiver._operation(project)["acknowledged"]
            assert not ReplayRecord.objects.filter(nonce=posts[-1][1]).exists()
            # Stale approved context must not roll back the durable high-water.
            with monkeypatch.context() as m:
                m.setattr(server, "_identity_and_authorization", lambda: (grant, auth, ca))
                with pytest.raises(CredentialReceiptDenied):
                    receiver.recover_acknowledgement(project.path, request_id=request_id, **kwargs)
            assert snapshot() == durable
            assert not ReplayRecord.objects.filter(nonce=posts[-1][1]).exists()
        else:
            result = receiver.recover_acknowledgement(project.path, request_id=request_id, **kwargs)
            assert result["status"] == "cancelled"
            assert result["request_id"] == request_id and result["cancel_id"] == cancel["cancel_id"]
            final = receiver._operation(project)
            assert final["acknowledged"] and final["ack_payload"] == cancel
            durable = snapshot()
            assert durable[0]["requests"][0]["status"] == "cancelled-after-delivery"
            assert durable[0]["requests"][0]["cancel_id"] == cancel["cancel_id"]
            assert durable[0]["rotation_required"] and final["ledger"]["rotation_required"]
            assert ReplayRecord.objects.filter(nonce=posts[-1][1]).exists()
            count = len(posts)
            assert receiver.recover_acknowledgement(project.path, request_id=request_id, **kwargs) == result
            assert len(posts) == count and snapshot() == durable

        renewed, nonce = posts[-1]
        assert renewed == dict(cancel, created_at=moment, expires_at=moment+60)
        assert nonce != first_nonce and len({n for _, n in posts}) == len(posts)
        assert receiver._operation(project)["ack_payload"] == cancel
        reader.assert_called_once_with(grant["authorization_id"])
        installer.assert_not_called()
        assert len(delivery_responses) == 1
        assert str(HttpsCredentialV1Operation.objects.get().request_id) == request_id
