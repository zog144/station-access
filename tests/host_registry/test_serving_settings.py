"""Actual WSGI startup and prefork serving-process evidence."""
import json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from django.test import SimpleTestCase
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zog.host_identify import signatures


class ServingSettingsTests(SimpleTestCase):
    def test_actual_loaded_settings_in_preload_and_forked_workers(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            key=Ed25519PrivateKey.generate()
            p=root/"control.pem"
            p.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            p.chmod(0o600)
            (root/"station-access.sqlite3").touch()
            authority=str(uuid.uuid4())
            fp=signatures.fingerprint(key.public_key())
            env=dict(os.environ,STATION_ACCESS_STATE_DIRECTORY=name,
                     DJANGO_SETTINGS_MODULE="zog.station_access.project.settings",
                     STATION_ACCESS_MANAGED_SETTINGS_REPORT="1",
                     HOST_MANAGED_ADMISSION_ENABLED="1",HOST_MANAGED_AUTHORITY_ID=authority,
                     HOST_MANAGED_SIGNING_KEY_FILE=str(p),HOST_MANAGED_EXPECTED_KEY_ID=fp,
                     HOST_MANAGED_REGISTRY_ID="primary",HOST_IDENTITY_ORIGIN="https://registry.example.test",
                     STATION_ACCESS_SECRET_KEY="SYNTHETIC_NEVER_EMIT_472")
            script="""
import os
from wsgiref.util import setup_testing_defaults
from zog.station_access.project.wsgi import application
from django.conf import settings
# Demonstrate actual loaded settings rather than /proc initial env.
os.environ["HOST_MANAGED_REGISTRY_ID"]="wrong-exec-environment"
for n in range(2):
    pid=os.fork()
    if pid==0:
        if n==1:
            settings.HOST_MANAGED_REGISTRY_ID="secondary"
        env={}
        setup_testing_defaults(env)
        env.update(PATH_INFO="/nonexistent-settings-probe/",HTTP_HOST="localhost")
        result=[]
        response=application(env,lambda status,headers:result.append(status))
        try:
            list(response)
        finally:
            if hasattr(response,"close"):response.close()
        os._exit(0 if result and result[0].startswith("404") else 7)
    _,status=os.waitpid(pid,0)
    assert os.waitstatus_to_exitcode(status)==0
"""
            result=subprocess.run([sys.executable,"-c",script],env=env,capture_output=True,text=True,timeout=45)
            self.assertEqual(result.returncode,0,result.stderr)
            lines=[json.loads(line.split(" ",1)[1]) for line in result.stderr.splitlines()
                   if line.startswith("STATION_MANAGED_SETTINGS ")]
            self.assertEqual(len(lines),3,lines)
            self.assertEqual([v["phase"] for v in lines],["wsgi-startup","wsgi-first-request","wsgi-first-request"])
            self.assertEqual(len({v["pid"] for v in lines}),3)
            self.assertEqual([v["registry_id"] for v in lines],["primary","primary","secondary"])
            for v in lines:
                self.assertEqual(v["status"],"pinned")
                self.assertEqual(v["authority_id"],authority)
                self.assertEqual(v["signer_fingerprint"],fp)
                self.assertEqual(v["expected_signer_fingerprint"],fp)
                self.assertEqual(v["origin"],"https://registry.example.test")
                self.assertTrue(v["admission_enabled"])
                self.assertTrue(v["start_ticks"])
                self.assertEqual(v["database_identity"]["inode"],(root/"station-access.sqlite3").stat().st_ino)
            self.assertNotIn("SYNTHETIC_NEVER_EMIT_472",result.stderr)
            self.assertNotIn(str(p),result.stderr)
            self.assertNotIn("wrong-exec-environment",result.stderr)
            # Disabled reporter must not emit even though the WSGI app loads.
            env["STATION_ACCESS_MANAGED_SETTINGS_REPORT"]="0"
            result=subprocess.run([sys.executable,"-c","from zog.station_access.project.wsgi import application"],
                                  env=env,capture_output=True,text=True,timeout=45)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertNotIn("STATION_MANAGED_SETTINGS ",result.stderr)
            # Both pins absent is legacy, not a valid rollout report.
            env.update(STATION_ACCESS_MANAGED_SETTINGS_REPORT="1",HOST_MANAGED_EXPECTED_KEY_ID="",HOST_MANAGED_REGISTRY_ID="")
            result=subprocess.run([sys.executable,"-c","from zog.station_access.project.wsgi import application"],
                                  env=env,capture_output=True,text=True,timeout=45)
            self.assertEqual(result.returncode,0,result.stderr)
            record=json.loads(next(line.split(" ",1)[1] for line in result.stderr.splitlines()
                                  if line.startswith("STATION_MANAGED_SETTINGS ")))
            self.assertEqual(record["status"],"invalid")
