import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch

from releases import update_entry


class CatalogReleaseTests(unittest.TestCase):
    def setUp(self):
        self.previous = {
            "id": "app.enduring",
            "name": "Enduring",
            "summary": "Daily excerpts and pictures.",
            "versionName": "0.4.3",
            "versionCode": 7,
            "minSdk": 26,
            "sha256": "0" * 64,
            "signerSha256": "1" * 64,
            "url": self.url("0.4.3"),
        }

    def url(self, version):
        return f"https://github.com/swishyswoosh/enduring/releases/download/v{version}/Enduring-{version}.apk"

    def discover(self, versions, **candidate_overrides):
        releases, metadata = [], []
        for version, code in versions:
            payload = version.encode()
            checksum = hashlib.sha256(payload).hexdigest()
            releases.append(dict(tag_name=f"v{version}", draft=False, prerelease=False, assets=[dict(
                name=f"Enduring-{version}.apk", state="uploaded", size=len(payload),
                digest=f"sha256:{checksum}", browser_download_url=self.url(version),
            )]))
            found = {**self.previous, "versionName": version, "versionCode": code, "sha256": checksum}
            metadata.append({**found, **candidate_overrides} if version == "0.4.4" else found)

        def download(args, **kwargs):
            version = args[-1].rsplit("/", 2)[1].removeprefix("v")
            Path(args[args.index("--output") + 1]).write_bytes(version.encode())

        with patch("releases.subprocess.run", side_effect=download), patch("releases.apk_metadata", side_effect=metadata):
            return update_entry(self.previous, self.previous, releases, None)

    def test_verified_upgrade_supersedes_changed_previous_asset(self):
        result = self.discover([("0.4.4", 8), ("0.4.3", 7)])
        self.assertEqual(result["url"], self.url("0.4.4"))
        self.assertEqual(result["versionCode"], 8)
        self.assertEqual(result["sha256"], hashlib.sha256(b"0.4.4").hexdigest())

    def test_changed_previous_asset_is_rejected_without_an_upgrade(self):
        with self.assertRaisesRegex(ValueError, "published APK replaced"):
            self.discover([("0.4.3", 7)])

    def test_different_apk_with_same_version_code_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "conflicting APKs with the same version code"):
            self.discover([("0.4.4", 7), ("0.4.3", 7)])

    def test_changed_previous_asset_with_the_upgrade_code_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "published APK replaced"):
            self.discover([("0.4.4", 8), ("0.4.3", 8)])

    def test_new_candidate_still_requires_matching_signer_and_digest(self):
        for override, message in (
            ({"signerSha256": "2" * 64}, "unexpected APK identity"),
            ({"sha256": "3" * 64}, "APK digest differs from GitHub"),
        ):
            with self.subTest(override=override), self.assertRaisesRegex(ValueError, message):
                self.discover([("0.4.4", 8), ("0.4.3", 7)], **override)
