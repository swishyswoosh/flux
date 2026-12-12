import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import catalog_format as catalog
import releases


class ReleaseReplacementTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.key = catalog.ML_DSA_87_HEADER + bytes(2592)
        self.url = "https://github.com/example/weather/releases/download/v1.0/weather.apk"
        self.previous = dict(id="org.example.weather", name="Weather", summary="Forecasts.",
                             url=self.url, versionName="1.0", versionCode=1, minSdk=26,
                             sha256="0" * 64, signerSha256="1" * 64, developerKey=catalog.b64(self.key))
        self.source = {k: self.previous[k] for k in ("id", "name", "summary", "url", "developerKey")}
        self.payloads = {self.url: b"corrected APK", self.url + ".sig": b"signature"}
        self.record = dict(url=self.url, versionName="1.0", versionCode=1,
                           previousSha256="0" * 64, previousSignerSha256="1" * 64,
                           sha256=hashlib.sha256(self.payloads[self.url]).hexdigest(),
                           signerSha256="2" * 64, minSdk=37,
                           signatureSha256=hashlib.sha256(self.payloads[self.url + ".sig"]).hexdigest(),
                           developerKeySha256=hashlib.sha256(self.key).hexdigest())
        self.path = self.root / "catalog/replacements/org.example.weather.json"
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps(self.record))
        self.metadata = {"id": self.previous["id"], **{k: self.record[k] for k in
                         ("versionName", "versionCode", "minSdk", "sha256", "signerSha256")}}
        self.expected = {**self.previous, **self.metadata}
        self.release = dict(tag_name="v1.0", draft=False, prerelease=False, assets=[
            dict(name=url.rsplit("/", 1)[1], browser_download_url=url, state="uploaded",
                 size=len(data), digest="sha256:" + hashlib.sha256(data).hexdigest())
            for url, data in self.payloads.items()])

    def download(self, args, **kwargs):
        Path(args[args.index("--output") + 1]).write_bytes(self.payloads[args[-1]])

    def test_exact_predecessor_can_be_replaced_once(self):
        with patch.object(releases, "ROOT", self.root):
            self.assertEqual(releases.replacement(self.previous, self.source), self.record)
            self.assertIsNone(releases.replacement(self.expected, self.source))
            later = dict(self.previous, url=self.url.replace("v1.0", "v2.0"), versionCode=2)
            self.assertIsNone(releases.replacement(later, self.source))
            for field in ("sha256", "signerSha256", "developerKey"):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    releases.replacement(dict(self.previous, **{field: "3" * 64}), self.source)

    def test_missing_approval_does_not_authorize_any_replacement(self):
        self.path.unlink()
        with patch.object(releases, "ROOT", self.root):
            self.assertIsNone(releases.replacement(self.previous, self.source))

    def test_download_signature_and_effective_sdk_are_verified(self):
        with (patch.object(releases.subprocess, "run", side_effect=self.download),
              patch.object(releases, "apk_metadata", return_value=self.metadata) as metadata,
              patch.object(catalog, "openssl") as openssl):
            result = releases.inspect_replacement(self.previous, self.source, self.record, [self.release], None)
            self.assertEqual(result, self.expected)
            self.assertEqual(metadata.call_args.kwargs, {"min_sdk": 37})
            self.assertIn("-verify", openssl.call_args.args)
            openssl.side_effect = ValueError("bad signature")
            with self.assertRaisesRegex(ValueError, "bad signature"):
                releases.inspect_replacement(self.previous, self.source, self.record, [self.release], None)

    def test_wrong_download_or_identity_never_reaches_signature_acceptance(self):
        with (patch.object(releases.subprocess, "run", side_effect=self.download),
              patch.object(releases, "apk_metadata", return_value={**self.metadata, "versionCode": 2}),
              patch.object(catalog, "openssl") as openssl):
            with self.assertRaisesRegex(ValueError, "identity differs"):
                releases.inspect_replacement(self.previous, self.source, self.record, [self.release], None)
            self.payloads[self.url + ".sig"] = b"wrong one"
            with self.assertRaisesRegex(ValueError, "approved bytes"):
                releases.inspect_replacement(self.previous, self.source, self.record, [self.release], None)
            openssl.assert_not_called()

    def test_missing_or_changed_signature_asset_is_rejected(self):
        for assets in (self.release["assets"][:1],
                       [self.release["assets"][0], {**self.release["assets"][1], "digest": "sha256:" + "f" * 64}]):
            with self.subTest(assets=assets), self.assertRaises(ValueError):
                releases.replacement_assets(self.record, [{**self.release, "assets": assets}])

    def test_signer_only_accepts_exact_reviewed_replacement(self):
        live = dict(schema=1, revision=1, apps=[self.previous])
        doc = dict(schema=1, revision=2, apps=[self.expected])
        args = SimpleNamespace(self_update=False, initialize=False, out=self.root / "catalog.json")
        with (patch.object(releases, "ROOT", self.root),
              patch.object(releases, "published_catalog", return_value=(live, b"signed")),
              patch.object(releases, "listing_sources", return_value=[self.source]),
              patch.object(releases, "urlopen", side_effect=lambda *a, **k: io.BytesIO(json.dumps(self.release).encode())),
              patch.object(releases, "sign_payload") as sign):
            with patch.dict(os.environ, CATALOG_PAYLOAD=catalog.b64(catalog.encode(doc)), CATALOG_SIGNING_KEY="unused"):
                releases.sign(args)
            sign.assert_called_once()
            for field, value in (("sha256", "f" * 64), ("signerSha256", "f" * 64),
                                 ("versionCode", 2), ("minSdk", 26)):
                altered = dict(doc, apps=[{**self.expected, field: value}])
                with self.subTest(field=field), patch.dict(os.environ,
                        CATALOG_PAYLOAD=catalog.b64(catalog.encode(altered)), CATALOG_SIGNING_KEY="unused"):
                    with self.assertRaisesRegex(ValueError, "differs from approved replacement"):
                        releases.sign(args)
            self.release["assets"][1]["digest"] = "sha256:" + "f" * 64
            with patch.dict(os.environ, CATALOG_PAYLOAD=catalog.b64(catalog.encode(doc)), CATALOG_SIGNING_KEY="unused"):
                with self.assertRaisesRegex(ValueError, "approved release digests"):
                    releases.sign(args)
            self.assertEqual(sign.call_count, 1)

    def test_metadata_uses_the_catalog_compatibility_floor(self):
        apk = self.root / "release.apk"
        apk.write_bytes(b"archive")
        with patch.object(releases.subprocess, "check_output", side_effect=[
                "Signer #1 certificate SHA-256 digest: " + "1" * 64,
                "package: name='org.example.weather' versionCode='1' versionName='1.0'\nsdkVersion:'26'\n"
        ]) as command:
            found = releases.apk_metadata(apk, self.root, min_sdk=37)
            self.assertEqual(found["minSdk"], 37)
            self.assertIn("--min-sdk-version", command.call_args_list[0].args[0])


if __name__ == "__main__":
    unittest.main()
