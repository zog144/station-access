"""Independent protocol review of PR27, exact producer bytes unchanged."""
import copy
import time
import uuid
from unittest.mock import patch
from django.test import TestCase, override_settings
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zog.host_identify import managed, recovery, signatures
from zog.station_access.host_registry.models import ManagedAdmission, ReplayRecord, SecurityAudit
from tests.host_registry.test_configure_managed import ConfigureManagedTests as Helpers
from tests.host_registry.test_identity import ORIGIN

@override_settings(HOST_IDENTITY_ORIGIN=ORIGIN, ALLOWED_HOSTS=["registry.example.test","testserver"],
    HOST_MANAGED_ADMISSION_ENABLED=False, HOST_MANAGED_AUTHORITY_ID="",
    HOST_MANAGED_SIGNING_KEY_FILE="", HOST_MANAGED_EXPECTED_KEY_ID="", HOST_MANAGED_REGISTRY_ID="")
class ProtocolReview(TestCase):
    request=Helpers.request
    send=Helpers.send
    pending=Helpers.pending
    approved=Helpers.approved
    setUp=Helpers.setUp
    write_key=Helpers.write_key
    run_config=Helpers.run_config
    database=Helpers.database
    selected=Helpers.selected
    session=Helpers.session

    def replay(self):
        return list(ReplayRecord.objects.order_by("pk").values())

    def make_session(self):
        response,pending=self.session()
        self.assertEqual(response.status_code,200,response.content)
        self.assertEqual(response.json()["public_key"],signatures.public_text(self.control.public_key()))
        expected=dict(iss=ORIGIN,aud=self.opts["authority_id"],sub=str(self.host.pk),
                      fingerprint=self.fp,**{k:pending[k] for k in ("installation_id","state_volume_id","registry_id","challenge","previous","boot_id")})
        claims=managed.session(response.json()["session"],self.control.public_key(),expected)
        self.assertEqual(claims,ManagedAdmission.objects.get(host=self.host).claims)
        return pending,claims

    def packet(self,pending,operation=None,host=None,key=None):
        host=host or self.host.pk
        return self.request(f"/api/hosts/{host}/managed-recovery/",
            dict(version=1,operation_id=operation or str(uuid.uuid4()),journal_sha256="a"*64,pending=pending),
            subject=str(host),key=key)

    def refused(self,packet,status,nonce_unchanged=True):
        before=self.database();replay=self.replay()
        with patch("zog.station_access.host_registry.managed_views.managed.sign",wraps=managed.sign) as sign:
            result=self.send(packet)
            self.assertEqual(result.status_code,status,result.content)
            sign.assert_not_called()
        self.assertEqual(self.database(),before)
        if nonce_unchanged:self.assertEqual(self.replay(),replay,"refused request consumed replay nonce")
        return result

    def test_positive_and_pin_refusals(self):
        before=self.database()
        self.assertEqual(self.run_config()["status"],"prepared")
        raw=self.output.read_bytes(); inode=self.output.stat().st_ino
        with self.selected():
            pending,claims=self.make_session()
            self.assertEqual(self.database()[:2],before[:2])
            self.assertEqual(self.run_config()["status"],"unchanged")
            self.assertEqual((self.output.read_bytes(),self.output.stat().st_ino),(raw,inode))
            # Advance only the fixture clock past actual issued expiry. Do not
            # rewrite the retained request, signed claims, epoch or checkpoint.
            now=claims["exp"]+1
            with patch("zog.station_access.host_registry.managed_views.time.time",return_value=now):
                for delta in ({"registry_id":"foreign"},{"authority_id":str(uuid.uuid4())}):
                    self.refused(self.packet(dict(pending,**delta)),401)
                self.refused(self.packet(pending,host=uuid.uuid4()),401)
                self.refused(self.packet(pending,key=Ed25519PrivateKey.generate()),401)
                for delta in ({"HOST_MANAGED_EXPECTED_KEY_ID":""},{"HOST_MANAGED_REGISTRY_ID":""}):
                    with override_settings(**delta):self.refused(self.packet(pending),503)
                self.write_key(Ed25519PrivateKey.generate())
                try:self.refused(self.packet(pending),503)
                finally:self.write_key(self.control)
                operation=str(uuid.uuid4());packet=self.packet(pending,operation)
                history=self.database();count=ReplayRecord.objects.count()
                result=self.send(packet);self.assertEqual(result.status_code,200,result.content)
                self.assertEqual(result.json()["public_key"],signatures.public_text(self.control.public_key()))
                expected=dict(iss=ORIGIN,aud=self.opts["authority_id"],sub=str(self.host.pk),
                    operation_id=operation,journal_sha256="a"*64,request_sha256=recovery.digest(pending),
                    fingerprint=self.fp,**{k:pending[k] for k in ("installation_id","state_volume_id","registry_id")})
                verified=recovery.verify(result.json()["evidence"],self.control.public_key(),expected,now)
                self.assertEqual((verified["epoch"],verified["checkpoint"],verified["session_expired_at"],verified["jti"]),
                                 (claims["epoch"],claims["checkpoint"],claims["exp"],operation))
                self.assertEqual(self.database(),history)
                self.assertEqual(ReplayRecord.objects.count(),count+1)
                self.assertEqual(self.send(packet).status_code,401)
                self.assertEqual(self.database(),history)

    def test_session_foreign_installation_must_not_consume_nonce(self):
        with self.selected():
            pending,claims=self.make_session()
            foreign=dict(pending,installation_id=str(uuid.uuid4()),challenge=str(uuid.uuid4()),
                         previous={k:claims[k] for k in ("epoch","checkpoint")})
            packet=self.request(f"/api/hosts/{self.host.pk}/managed-session/",foreign,subject=str(self.host.pk))
            self.refused(packet,409)

    def test_recovery_foreign_installation_must_not_consume_nonce(self):
        with self.selected():
            pending,claims=self.make_session()
            with patch("zog.station_access.host_registry.managed_views.time.time",return_value=claims["exp"]+1):
                self.refused(self.packet(dict(pending,installation_id=str(uuid.uuid4()))),409)

    def test_recovery_wrong_pending_must_not_consume_nonce(self):
        with self.selected():
            pending,claims=self.make_session()
            with patch("zog.station_access.host_registry.managed_views.time.time",return_value=claims["exp"]+1):
                self.refused(self.packet(dict(pending,challenge=str(uuid.uuid4()))),409)

    def test_session_state_checkpoint_missing_history_and_expiry_refused(self):
        with self.selected():
            previous={"epoch":1,"checkpoint":str(uuid.uuid4())}
            value=dict(version=1,installation_id=str(uuid.uuid4()),state_volume_id=str(uuid.uuid4()),
                       authority_id=self.opts["authority_id"],registry_id="primary",challenge=str(uuid.uuid4()),
                       previous=previous,boot_id=str(uuid.uuid4()))
            def session_packet(v):
                return self.request(f"/api/hosts/{self.host.pk}/managed-session/",v,subject=str(self.host.pk))
            self.refused(session_packet(value),409)
            pending,claims=self.make_session()
            previous={k:claims[k] for k in ("epoch","checkpoint")}
            for delta in ({"state_volume_id":str(uuid.uuid4()),"previous":previous},
                          {"previous":{"epoch":claims["epoch"],"checkpoint":str(uuid.uuid4())}}):
                self.refused(session_packet(dict(pending,challenge=str(uuid.uuid4()),**delta)),409)
            with patch("zog.station_access.host_registry.managed_views.time.time",return_value=claims["exp"]+1):
                self.refused(session_packet(pending),409)
            # A new, valid continuation consumes its nonce once, and only once.
            continuation=dict(pending,challenge=str(uuid.uuid4()),previous=previous)
            packet=session_packet(continuation)
            count=ReplayRecord.objects.count()
            response=self.send(packet)
            self.assertEqual(response.status_code,200,response.content)
            row=ManagedAdmission.objects.get(host=self.host)
            self.assertEqual(row.epoch,claims["epoch"]+1)
            self.assertEqual(ReplayRecord.objects.count(),count+1)
            self.refused(packet,401)

    def test_recovery_state_missing_history_unexpired_and_checkpoint_refused(self):
        with self.selected():
            value=dict(version=1,installation_id=str(uuid.uuid4()),state_volume_id=str(uuid.uuid4()),
                       authority_id=self.opts["authority_id"],registry_id="primary",challenge=str(uuid.uuid4()),
                       previous=None,boot_id=str(uuid.uuid4()))
            self.refused(self.packet(value),409)
            pending,claims=self.make_session()
            self.refused(self.packet(pending),409)
            with patch("zog.station_access.host_registry.managed_views.time.time",return_value=claims["exp"]+1):
                self.refused(self.packet(dict(pending,state_volume_id=str(uuid.uuid4()))),409)
                # Corrupt only the disposable fixture's checkpoint projection.
                # Refusal must not rewrite or consume anything to "repair" it.
                ManagedAdmission.objects.filter(host=self.host).update(checkpoint=uuid.uuid4())
                self.refused(self.packet(pending),409)
