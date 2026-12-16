import hashlib
import re
import tempfile
import os
import shutil
from types import SimpleNamespace

import catalog_format as catalog
import releases
import storefront
from pathlib import Path
import unittest
from unittest.mock import patch

from releases import listing_text, update_entry


class CatalogReleaseTests(unittest.TestCase):
    def setUp(self):
        self.previous = {
            "id": "org.example.weather",
            "name": "Weather",
            "summary": "Weather forecasts.",
            "versionName": "0.4.3",
            "versionCode": 7,
            "minSdk": 26,
            "sha256": "0" * 64,
            "signerSha256": "1" * 64,
            "url": self.url("0.4.3"),
        }

    def url(self, version):
        return f"https://github.com/example/weather/releases/download/v{version}/Weather-{version}.apk"

    def discover(self, versions, **candidate_overrides):
        releases, metadata = [], []
        for version, code in versions:
            payload = version.encode()
            checksum = hashlib.sha256(payload).hexdigest()
            releases.append(dict(tag_name=f"v{version}", draft=False, prerelease=False, assets=[dict(
                name=f"Weather-{version}.apk", state="uploaded", size=len(payload),
                digest=f"sha256:{checksum}", browser_download_url=self.url(version),
            )]))
            found = {**self.previous, "versionName": version, "versionCode": code, "sha256": checksum}
            metadata.append({**found, **candidate_overrides} if version == "0.4.4" else found)

        def download(args, **kwargs):
            version = args[-1].rsplit("/", 2)[1].removeprefix("v")
            Path(args[args.index("--output") + 1]).write_bytes(version.encode())

        with patch("releases.subprocess.run", side_effect=download), patch("releases.apk_metadata", side_effect=metadata):
            return update_entry(self.previous, self.previous, releases, None)

    def test_category_is_read_from_listing_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "app.example.md"
            source.write_text("# Example\n\nDescription.\n\nAPK: https://github.com/example/weather/releases/download/v1.0/weather.apk\nCategory: Weather & Maps\nKeywords: rain, radar\n")
            listing = listing_text(source)
            self.assertEqual(listing.category, "Weather & Maps")
            self.assertEqual(listing.summary, "Description.")
            self.assertEqual(listing.keywords, "rain radar")

    def test_developer_key_enrollment_rejects_invalid_or_ambiguous_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "org.example.weather.md"
            listing = f"# Weather\n\nForecasts.\n\nAPK: {self.url('1.0')}\nCategory: Weather\n"
            source.write_text(listing + "Developer key: pending\n")
            self.assertEqual(listing_text(source).developer_key, "")
            for value in ("", "not-base64", "YWJj", "pending\nDeveloper key: pending"):
                with self.subTest(value=value):
                    source.write_text(listing + f"Developer key: {value}\n")
                    with self.assertRaises(ValueError):
                        listing_text(source)

    def test_supported_developer_keys_survive_signed_catalog_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            private, public = root / "feed.key", root / "feed.pub"
            catalog.openssl("genpkey", "-algorithm", "ML-DSA-87", "-out", private)
            public.write_bytes(catalog.openssl("pkey", "-in", private, "-pubout"))
            names = ["RSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
            names.extend(f"SLH-DSA-{h}-{v}" for h in ("SHA2", "SHAKE")
                         for v in ("128s", "128f", "192s", "192f", "256s", "256f"))
            entries = []
            for index, name in enumerate(names):
                with self.subTest(algorithm=name):
                    developer = root / "developer.key"
                    options = ["-quiet", "-pkeyopt", "rsa_keygen_bits:4096"] if name == "RSA" else []
                    catalog.openssl("genpkey", "-algorithm", name, *options, "-out", developer)
                    key = catalog.b64(catalog.openssl("pkey", "-in", developer, "-pubout", "-outform", "DER"))
                    source = root / "weather.md"
                    source.write_text(f"# Weather\n\nForecast.\n\nAPK: {self.url('1.0')}\nCategory: Weather\nDeveloper key: {key}\n")
                    self.assertEqual(listing_text(source).developer_key, key)
                    entries.append(dict(self.previous, id=f"org.example.weather{index}", developerKey=key))
            payload = catalog.encode(dict(schema=1, revision=1, apps=entries))
            output = root / "catalog.json"
            releases.sign_payload(payload, public, output, private.read_text())
            self.assertEqual(catalog.verified(output.read_bytes(), public)["apps"], entries)

    def test_signer_change_requires_the_enrolled_upgrade(self):
        entry = dict(self.previous, url=self.url("0.4.4"), versionName="0.4.4", versionCode=8,
                     developerKey="new key", signerSha256="2" * 64, sha256="3" * 64)
        source = dict(entry, signerChangeSha256=entry["sha256"])
        self.assertTrue(releases.changing_signer(self.previous, source))
        releases.check_signer_change(self.previous, source, entry)
        self.assertFalse(releases.changing_signer(entry, source))
        for change in (dict(sha256=self.previous["sha256"]), dict(versionCode=7),
                       dict(developerKey="other key"), dict(url=self.previous["url"]),
                       dict(versionName="2"), dict(id="other.package")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                releases.check_signer_change(self.previous, source, dict(entry, **change))

    def test_category_edit_reaches_signed_feed_snapshot_and_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "output"
            output.mkdir()
            listing_dir = root / "catalog/entries"
            listing_dir.mkdir(parents=True)
            listing = listing_dir / "org.example.weather.md"
            key = root / "test.key"
            public = root / releases.PUBLIC_KEY
            catalog.openssl("genpkey", "-algorithm", "ML-DSA-87", "-out", key)
            public.write_bytes(catalog.openssl("pkey", "-in", key, "-pubout"))
            developer = root / "developer.key"
            catalog.openssl("genpkey", "-algorithm", "ML-DSA-87", "-out", developer)
            developer_key = catalog.b64(catalog.public_der(developer, private=True))
            seed = catalog.encode(dict(schema=1, revision=1, apps=[self.previous]))
            releases.sign_payload(seed, public, output / "catalog.json", key.read_text())
            for asset in ("catalog-template.html", "app-template.html", "index.html", "docs.html", "about.html", "store.css",
                          "field.webp", "search.js", "gallery.js", "download-qr.png"):
                shutil.copyfile(releases.ROOT / asset, root / asset)
            shutil.copytree(releases.ROOT / "fonts", root / "fonts")
            (output / "icons").mkdir()
            (output / "icons" / (self.previous["sha256"] + ".png")).touch()
            with patch.object(releases, "ROOT", root), patch.object(storefront, "ROOT", root):
                for category in ("Calendars", "Robots", "Query", "Results", 'Maps & "Places"'):
                    listing.write_text(f"# Weather\n\nDescription.\n\n![Forecast](https://example.org/forecast.png)\n\nAPK: https://github.com/example/weather/releases/download/v1.0/weather.apk\nCategory: {category}\nKeywords: daily, weather\nDeveloper key: {developer_key}\n")
                    with patch.dict(os.environ, CATALOG_SIGNING_KEY=key.read_text()):
                        releases.search_catalog(SimpleNamespace(directory=output))
                    plain = catalog.verified((output / "catalog.json").read_bytes(), public)
                    old = catalog.verified((output / "catalog-search.json").read_bytes(), public, schema=2)
                    new = catalog.verified((output / "catalog-listings.json").read_bytes(), public, schema=3)
                    self.assertEqual(plain["apps"], [self.previous])
                    self.assertEqual(old["apps"], [{**self.previous, "keywords": "daily weather", "developerKey": developer_key}])
                    self.assertEqual(new["apps"], [{**old["apps"][0], "category": category}])
                    self.assertGreater(new["revision"], old["revision"])
                    snapshot = output / "categories.json"
                    releases.export_categories(SimpleNamespace(output=snapshot))
                    self.assertEqual(catalog.parse(snapshot.read_bytes()), {"org.example.weather": category})
                    (output / "org.example.weather.permissions.json").write_text('["android.permission.INTERNET"]')
                    info = dict(title="Weather", summary="Forecast", description="Release description",
                                screenshots=[], notes="Fixes", date="2026-12-01", size=1234,
                                publisher="example", project="https://github.com/example/weather",
                                source="https://github.com/example/weather/tree/tag",
                                release="https://github.com/example/weather/releases", license=None)
                    storefront.render(output, lambda app, directory, **kwargs: info)
                    detail = (output / "apps/org.example.weather/index.html").read_text()
                    self.assertIn('src="https://example.org/forecast.png" alt="Forecast"', detail)
                    self.assertEqual(releases.listing_text(listing).summary, "Description.")
                    self.assertIn('href="developer-key.pem">Developer public key</a>', detail)
                    self.assertEqual(catalog.b64(catalog.public_der(output / "apps/org.example.weather/developer-key.pem")), developer_key)
                    self.assertIn("Release description", detail)
                    self.assertIn("android.permission.INTERNET", detail)
                    page = (output / "apps.html").read_text()
                    ids = re.findall(r' id="([^"]+)"', page)
                    self.assertEqual(len(ids), len(set(ids)), f"Duplicate HTML id for {category}")
                    anchor = re.search(r'<h2 id="([^"]+)">' + re.escape(storefront.escape(category)) + "</h2>", page)[1]
                    self.assertIn(f'<a href="#{anchor}">{storefront.escape(category)}</a>', page)
                    if category in ("Robots", "Calendars"):
                        self.assertEqual(anchor, category.lower())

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
            ({"id": "app.unrelated"}, "unexpected APK identity"),
            ({"signerSha256": "2" * 64}, "unexpected APK identity"),
            ({"sha256": "3" * 64}, "APK digest differs from GitHub"),
        ):
            with self.subTest(override=override), self.assertRaisesRegex(ValueError, message):
                self.discover([("0.4.4", 8), ("0.4.3", 7)], **override)

    def test_one_markdown_enrolls_then_updates_using_signed_catalog(self):
        self.check_markdown_enrollment("build-101/reader.apk", "build-102/reader.apk")

    def test_version_code_in_release_asset_filename(self):
        self.check_markdown_enrollment("1.0/calculator-10-foss-release.apk", "2.0/calculator-11-foss-release.apk",
                                       initial_code=10)

    def check_markdown_enrollment(self, first_asset, next_asset, initial_code=1):
        import io
        import json

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            listings = root / "catalog/entries"
            listings.mkdir(parents=True)
            key = root / "test.key"
            public = root / releases.PUBLIC_KEY
            catalog.openssl("genpkey", "-algorithm", "ML-DSA-87", "-out", key)
            public.write_bytes(catalog.openssl("pkey", "-in", key, "-pubout"))
            bootstrap = root / "catalog/catalog.json"
            releases.sign_payload(catalog.encode(dict(schema=1, revision=1, apps=[])), public, bootstrap, key.read_text())
            live = root / "live.json"
            shutil.copyfile(bootstrap, live)
            (root / "catalog/url.txt").write_text("https://example.org/catalog.json")
            listing = listings / "app.reader.md"
            base = "https://github.com/example/reader/releases/download/"
            initial = base + first_asset
            following = base + next_asset
            first_tag, first_name = first_asset.split("/")
            next_tag, next_name = next_asset.split("/")
            body = f"# Reader\n\nRead books.\n\nAPK: {initial}\nCategory: Books\n"
            listing.write_text(body)
            payload = root / "proposed.json"
            args = SimpleNamespace(self_only=False, initialize=False, refresh_page=False, gh="gh",
                                   build_tools=None, output=payload, self_update=False, out=live)
            metadata = {}
            api = []
            for url, version, code in [(following, "2.0", initial_code + 1), (initial, "1.0", initial_code)]:
                tag = url.split("/")[-2]
                digest = hashlib.sha256(tag.encode()).hexdigest()
                metadata[tag] = dict(id="app.reader", versionName=version, versionCode=code, minSdk=26,
                                     sha256=digest, signerSha256="a"*64)
                api.append(dict(tag_name=tag, draft=False, prerelease=False, assets=[dict(
                    name=url.rsplit("/", 1)[1], state="uploaded", size=len(tag), browser_download_url=url,
                    digest="sha256:" + digest)]))

            # Serve signed Pages bytes, GitHub tag metadata and local stand-ins for the two APK assets.
            def fetch(request, timeout):
                if isinstance(request, str):
                    tag = request.rsplit("/", 1)[1]
                    self.assertEqual(request, f"https://api.github.com/repos/example/reader/releases/tags/{tag}")
                    release, = [r for r in api if r["tag_name"] == tag]
                    return io.BytesIO(json.dumps(release).encode())
                return io.BytesIO(live.read_bytes())

            real_run = releases.subprocess.run

            def run(cmd, **kwargs):
                if cmd[0] == "curl":
                    tag = cmd[-1].split("/")[-2]
                    Path(cmd[cmd.index("--output") + 1]).write_bytes(tag.encode())
                    return
                return real_run(cmd, **kwargs)

            with (patch.object(releases, "ROOT", root), patch.object(releases, "urlopen", side_effect=fetch),
                  patch.object(releases.subprocess, "check_output", side_effect=lambda *a, **kw: json.dumps([api])),
                  patch.object(releases.subprocess, "run", side_effect=run),
                  patch.object(releases, "apk_metadata", side_effect=lambda p, t: metadata[p.read_text()])):
                def sign(doc):
                    with patch.dict(os.environ, CATALOG_PAYLOAD=catalog.b64(catalog.encode(doc)),
                                    CATALOG_SIGNING_KEY=key.read_text()):
                        releases.sign(args)

                for field, value, error in [
                        ("id", "app.other", "unexpected enrollment APK package"),
                        ("sha256", "b"*64, "digest differs")]:
                    with patch.dict(metadata[first_tag], {field: value}), self.assertRaisesRegex(ValueError, error):
                        releases.discover(args)
                releases.discover(args)
                doc = catalog.parse(payload.read_bytes())
                app, = doc["apps"]
                self.assertEqual(app["url"], initial)
                self.assertEqual(app["signerSha256"], "a"*64)
                for field, value, error in [
                        ("url", following, "exact approved APK URL"), ("sha256", "b"*64, "checksum differs")]:
                    with patch.dict(app, {field: value}), self.assertRaisesRegex(ValueError, error):
                        sign(doc)
                sign(doc)
                listing.write_text(body.replace("example/reader", "someone/reader"))
                with self.assertRaisesRegex(ValueError, "outside approved source"):
                    releases.discover(args)
                listing.write_text(body.replace("Read books.", "Read more books."))
                with patch.dict(metadata[next_tag], signerSha256="c"*64), self.assertRaisesRegex(
                        ValueError, "unexpected APK identity"):
                    releases.discover(args)
                with patch.dict(api[0]["assets"][0], digest=None), self.assertRaisesRegex(ValueError, "requires.*digest"):
                    releases.discover(args)
                if first_name != next_name:
                    with patch.dict(metadata[next_tag], versionCode=99), self.assertRaisesRegex(
                            ValueError, "unexpected APK identity"):
                        releases.discover(args)
                releases.discover(args)
                updated = catalog.parse(payload.read_bytes())
                if first_name != next_name:
                    with patch.dict(updated["apps"][0], versionCode=99), self.assertRaisesRegex(
                            ValueError, "outside approved source"):
                        sign(updated)
                self.assertEqual(updated["apps"][0]["url"], following)
                with patch.dict(updated["apps"][0], signerSha256="c"*64), self.assertRaisesRegex(
                        ValueError, "outside approved source"):
                    sign(updated)
                sign(updated)
                final = catalog.verified(live.read_bytes(), public)
                self.assertEqual(final["apps"][0]["versionCode"], initial_code + 1)
                self.assertEqual(final["apps"][0]["summary"], "Read more books.")
                self.assertEqual(catalog.verified(bootstrap.read_bytes(), public)["apps"], [])
                listing.unlink()
                with patch.object(releases.subprocess, "check_output", side_effect=AssertionError("polled removed app")):
                    releases.discover(args)
                removed = catalog.parse(payload.read_bytes())
                self.assertGreater(removed["revision"], final["revision"])
                self.assertEqual(removed["apps"], [])
                with self.assertRaisesRegex(ValueError, "listing set"):
                    sign(final)
                sign(removed)
                shutil.copyfile(live, root / "catalog.json")
                with patch.dict(os.environ, CATALOG_SIGNING_KEY=key.read_text()):
                    releases.search_catalog(SimpleNamespace(directory=root))
                for schema, filename in enumerate(("catalog.json", "catalog-search.json", "catalog-listings.json"), 1):
                    feed = catalog.verified((root / filename).read_bytes(), public, schema=schema)
                    self.assertEqual(feed["apps"], [])
                pages = root / "pages"
                pages.mkdir()
                shutil.copyfile(root / "catalog-listings.json", pages / "catalog-listings.json")
                for asset in ("catalog-template.html", "app-template.html", "index.html", "docs.html", "about.html", "store.css",
                              "field.webp", "search.js", "gallery.js", "download-qr.png"):
                    shutil.copyfile(storefront.ROOT / asset, root / asset)
                shutil.copytree(storefront.ROOT / "fonts", root / "fonts")
                with patch.object(storefront, "ROOT", root):
                    storefront.render(pages)
                self.assertIn("No apps listed.", (pages / "apps.html").read_text())
                self.assertNotIn("app-heading", (pages / "apps.html").read_text())
                self.assertFalse((pages / "icons" / (app["sha256"] + ".png")).exists())
