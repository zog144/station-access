import io
import json
import os
import uuid
from pathlib import Path
from django.core.management import call_command, CommandError
from django.test import TestCase, override_settings
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zog.host_identify import signatures, managed
from zog.station_access.host_registry.models import Host, HostIdentity, ManagedAdmission
from tests.host_registry.test_identity import IdentityTests, ORIGIN


@override_settings(HOST_IDENTITY_ORIGIN=ORIGIN, ALLOWED_HOSTS=["registry.example.test","testserver"],
    HOST_MANAGED_ADMISSION_ENABLED=False, HOST_MANAGED_AUTHORITY_ID="",
    HOST_MANAGED_SIGNING_KEY_FILE="", HOST_MANAGED_EXPECTED_KEY_ID="", HOST_MANAGED_REGISTRY_ID="")
class ConfigureManagedTests(TestCase):
    request = IdentityTests.request
    send = IdentityTests.send
    pending = IdentityTests.pending
    approved = IdentityTests.approved

    def setUp(self):
        IdentityTests.setUp(self)
        self.host = self.approved()
        self.path = Path(self.root.name)/"control.pem"
        self.control = Ed25519PrivateKey.generate()
        self.write_key(self.control)
        self.output = Path(self.root.name)/"managed-admission.env"
        self.opts = dict(host_id=str(self.host.pk), host_fingerprint=self.fp,
            authority_id=str(uuid.uuid4()), registry_id="primary", expected_origin=ORIGIN,
            expected_key_id=signatures.fingerprint(self.control.public_key()),
            signing_key_file=str(self.path), output=str(self.output))

    def write_key(self,key):
        self.path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.path.chmod(0o600)

    def run_config(self, **changes):
        out=io.StringIO()
        call_command("configure_managed_admission", stdout=out, **dict(self.opts, **changes))
        return json.loads(out.getvalue())

    def database(self):
        return [list(m.objects.order_by("pk").values()) for m in (Host, HostIdentity, ManagedAdmission)]

    def selected(self):
        return override_settings(HOST_MANAGED_ADMISSION_ENABLED=True,
            HOST_MANAGED_AUTHORITY_ID=self.opts["authority_id"],
            HOST_MANAGED_SIGNING_KEY_FILE=str(self.path),
            HOST_MANAGED_EXPECTED_KEY_ID=self.opts["expected_key_id"], HOST_MANAGED_REGISTRY_ID="primary")

    def session(self, **changes):
        value=dict(version=1, installation_id=str(uuid.uuid4()), state_volume_id=str(uuid.uuid4()),
            authority_id=self.opts["authority_id"], registry_id="primary", challenge=str(uuid.uuid4()),
            previous=None, boot_id=str(uuid.uuid4()))
        value.update(changes)
        return self.send(self.request(f"/api/hosts/{self.host.pk}/managed-session/",value,subject=str(self.host.pk))),value

    def test_prepare_rerun_then_signed_admission_retains_host(self):
        before=self.database()
        result=self.run_config()
        self.assertEqual(result["status"],"prepared")
        self.assertEqual(result["signer_fingerprint"],self.opts["expected_key_id"])
        raw=self.output.read_bytes(); st=self.output.stat()
        self.assertIn(b"HOST_MANAGED_ADMISSION_ENABLED=1\n",raw)
        self.assertEqual(st.st_mode & 0o777,0o600)
        self.assertEqual(self.run_config()["status"],"unchanged")
        self.assertEqual((self.output.read_bytes(),self.output.stat().st_ino),(raw,st.st_ino))
        self.assertEqual(self.database(),before)
        self.assertEqual(self.session()[0].status_code,503)
        with self.selected():
            self.assertEqual(self.session(registry_id="foreign")[0].status_code,401)
            self.assertFalse(ManagedAdmission.objects.exists())
            response,value=self.session()
            self.assertEqual(response.status_code,200)
            claims=managed.session(response.json()["session"],self.control.public_key(),
                dict(iss=ORIGIN,aud=self.opts["authority_id"],sub=str(self.host.pk),fingerprint=self.fp,
                     **{k:value[k] for k in ("installation_id","state_volume_id","registry_id","challenge","previous","boot_id")}))
            self.assertEqual(claims["epoch"],1)
            retained=self.database()
            self.assertEqual(self.run_config()["status"],"unchanged")
            self.assertEqual(self.database(),retained)
            self.assertEqual(retained[:2],before[:2])

    def test_missing_mismatched_and_unsafe_signer_refused(self):
        before=self.database()
        for changes in ({"expected_key_id":"a"*64},{"host_fingerprint":"b"*64},
                        {"host_id":str(uuid.uuid4())},{"expected_origin":"https://wrong.example"},
                        {"signing_key_file":str(self.path.parent/"absent.pem")}):
            with self.subTest(changes=changes), self.assertRaises(CommandError):
                self.run_config(**changes)
        self.path.chmod(0o644)
        with self.assertRaises(CommandError): self.run_config()
        self.path.chmod(0o600)
        alias=self.path.parent/"alias.pem";os.link(self.path,alias)
        with self.assertRaises(CommandError): self.run_config()
        alias.unlink()
        self.assertFalse(self.output.exists())
        self.assertEqual(self.database(),before)

    def test_existing_conflict_and_replaced_signer_refused(self):
        self.run_config()
        raw=self.output.read_bytes()
        with self.assertRaises(CommandError): self.run_config(authority_id=str(uuid.uuid4()))
        with override_settings(HOST_MANAGED_AUTHORITY_ID=str(uuid.uuid4())):
            with self.assertRaises(CommandError): self.run_config()
        self.assertEqual(self.output.read_bytes(),raw)
        self.write_key(Ed25519PrivateKey.generate())
        with self.assertRaises(CommandError): self.run_config()
        with self.selected():
            self.assertEqual(self.session()[0].status_code,503)
        self.assertFalse(ManagedAdmission.objects.exists())

    def test_revoked_identity_and_conflicting_history_refused(self):
        with self.selected():
            self.assertEqual(self.session()[0].status_code,200)
        with self.assertRaises(CommandError): self.run_config(registry_id="other")
        HostIdentity.objects.filter(pk=self.fp).update(status="revoked")
        before=self.database()
        with self.assertRaises(CommandError): self.run_config()
        self.assertEqual(self.database(),before)
        self.assertFalse(self.output.exists())
