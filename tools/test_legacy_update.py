import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import catalog_format as catalog
import legacy_update
import releases


class LegacyUpdateTests(unittest.TestCase):
    def test_first_bridge_and_later_reuse_without_old_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keys = root / "catalog"
            keys.mkdir()
            legacy = root / "legacy"
            catalog.openssl("genpkey", "-algorithm", "ML-DSA-87", "-out", legacy)
            catalog.openssl("pkey", "-in", legacy, "-pubout", "-out", keys / "legacy.pub")
            private, cert = root / "rsa.pem", root / "test.crt"
            catalog.openssl("req", "-new", "-x509", "-newkey", "rsa:4096", "-noenc", "-subj", "/CN=Test",
                            "-keyout", private, "-out", cert)
            catalog.openssl("pkey", "-in", private, "-pubout", "-out", keys / "publisher.pub")
            catalog.openssl("pkcs12", "-export", "-inkey", private, "-in", cert, "-name", "test",
                            "-passout", "pass:fixture", "-out", root / "flux.p12")
            entry = dict(id="app.flux", name="Flux", summary="Store update", versionName="0.3.19",
                         versionCode=22, minSdk=26, sha256="1" * 64, signerSha256=releases.FLUX_SIGNER,
                         url=releases.FLUX_RELEASES + "v0.3.19/flux.apk")
            candidate = dict(schema=1, revision=22, apps=[entry])
            previous = dict(schema=1, revision=21, apps=[dict(entry, versionName="0.3.18", versionCode=21,
                            url=releases.FLUX_RELEASES + "v0.3.18/flux.apk")])
            with patch.dict(os.environ, RUNNER_TEMP=str(root), PATCH_STORE_PASSWORD="fixture", PATCH_ALIAS="test"):
                releases.sign_payload(catalog.encode(candidate), keys / "publisher.pub", root / "flux-update.json")
            with patch.object(releases, "ROOT", root):
                with patch.object(legacy_update, "existing", return_value=(previous, None)), patch.dict(
                        os.environ, {"LEGACY_FEED_KEY": (root / "legacy").read_text()}):
                    legacy_update.bridge(root)
                raw = (root / "legacy-update.json").read_bytes()
                self.assertEqual(candidate, catalog.verified(raw, keys / "legacy.pub"))
                with patch.object(legacy_update, "existing", return_value=(candidate, raw)), patch.dict(
                        os.environ, {}, clear=True):
                    legacy_update.bridge(root)
                self.assertEqual(raw, (root / "legacy-update.json").read_bytes())
