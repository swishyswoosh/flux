import hashlib
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import apk_icons


class ApkIconTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.apk = self.root / "release.apk"
        self.apk.write_bytes(b"archive")
        self.entry = dict(id="org.example.app", versionCode=2, versionName="1.0", minSdk=26,
                          signerSha256="a" * 64, sha256=hashlib.sha256(b"archive").hexdigest())

    def test_digest_is_checked_before_parsing_archive(self):
        self.apk.write_bytes(b"replaced")
        with patch.object(apk_icons.releases, "apk_metadata") as inspect:
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                apk_icons.verified_launcher(self.entry, self.apk, self.root)
            inspect.assert_not_called()

    def test_wrong_identity_is_rejected_before_rendering(self):
        for field, changed in dict(id="org.other", signerSha256="f" * 64, versionCode=3,
                                   versionName="2", minSdk=27).items():
            with self.subTest(field=field), patch.object(apk_icons.releases, "apk_metadata",
                                                        return_value={**self.entry, field: changed}):
                with self.assertRaisesRegex(ValueError, "identity or version"):
                    apk_icons.verified_launcher(self.entry, self.apk, self.root)

    def test_unsigned_input_does_not_access_a_device(self):
        self.apk.write_bytes(b'{"schema":1,"revision":1,"apps":[]}')
        with patch.object(apk_icons, "run") as command:
            with self.assertRaisesRegex(ValueError, "envelope"):
                apk_icons.generate(self.apk, self.root, self.root, self.root, "emulator-5554")
            command.assert_not_called()

    def test_refuses_physical_device_before_installation(self):
        with patch.object(apk_icons.catalog, "verified", return_value={"apps": []}):
            with patch.object(apk_icons, "run") as command:
                with self.assertRaisesRegex(ValueError, "disposable Android Emulator"):
                    apk_icons.generate(self.apk, self.root, self.root, self.root, "physical-serial")
                command.assert_not_called()

    def test_skips_preview_platforms_and_compares_minor_versions_numerically(self):
        for version in ("35", "37.2", "37.10", "Preview"):
            platform = self.root / "platforms" / f"android-{version}"
            platform.mkdir(parents=True)
            (platform / "android.jar").touch()
        selected = apk_icons.select_platform(self.root)
        self.assertEqual(selected.parent.name, "android-37.10")

    def test_incomplete_and_oversized_images_are_rejected(self):
        for dimensions, end in [((257, 1), b"IEND"), ((32, 32), b"IDAT")]:
            with self.subTest(dimensions=dimensions):
                data = (apk_icons.PNG_SIGNATURE + struct.pack(">I", 13) + b"IHDR"
                        + struct.pack(">II", *dimensions) + bytes(20) + end + bytes(4))
                with self.assertRaisesRegex(ValueError, "incomplete or oversized"):
                    apk_icons.validate_png(data)


# Run on a disposable emulator with FLUX_TEST_ICON_EMULATOR=1, ANDROID_HOME,
# ANDROID_SERIAL, FLUX_TEST_BUILD_TOOLS, and Pillow installed in the test environment.
class NativeDrawableTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("FLUX_TEST_ICON_EMULATOR") == "1",
                         "requires an explicitly selected disposable emulator")
    def test_android_launcher_drawables(self):
        import io
        import re
        from PIL import Image

        sdk = Path(os.environ["ANDROID_HOME"])
        serial = os.environ["ANDROID_SERIAL"]
        self.assertIsNotNone(re.fullmatch(r"emulator-[0-9]+", serial))
        adb = [sdk / "platform-tools/adb", "-s", serial]
        self.assertEqual(apk_icons.run([*adb, "shell", "getprop", "ro.kernel.qemu"],
                                       capture_output=True, text=True).stdout.strip(), "1")
        tools = Path(os.environ["FLUX_TEST_BUILD_TOOLS"])
        platform = apk_icons.select_platform(sdk)
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            harness = apk_icons.compile_renderer(work, tools, platform)
            apk_icons.run([*adb, "install", harness])
            self.addCleanup(apk_icons.run, [*adb, "uninstall", apk_icons.PACKAGE])
            sources = work / "res"
            (sources / "drawable").mkdir(parents=True)
            bitmap_dir = sources / "drawable-nodpi"
            bitmap_dir.mkdir()
            Image.new("RGBA", (80, 40), "red").save(bitmap_dir / "wide.png")
            (sources / "drawable/adaptive.xml").write_text(
                '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">'
                '<background android:drawable="@android:color/transparent"/><foreground>'
                '<inset android:inset="40%" android:drawable="@android:color/white"/>'
                '</foreground></adaptive-icon>')
            compiled = work / "resources.zip"
            apk_icons.run([tools / "aapt2", "compile", "--dir", sources, "-o", compiled])
            for resource in ("adaptive", "wide", None):
                with self.subTest(resource=resource):
                    icon = f' android:icon="@drawable/{resource}"' if resource else ""
                    manifest = work / "AndroidManifest.xml"
                    manifest.write_text(
                        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                        'package="org.example.fixture"><uses-sdk android:minSdkVersion="26"/>'
                        f'<application{icon}/></manifest>')
                    archive = work / "fixture.apk"
                    apk_icons.run([tools / "aapt2", "link", "-I", platform, "--manifest",
                                   manifest, "-o", archive, compiled])
                    png = apk_icons.render_archive(adb, archive, {"id": "org.example.fixture"}, None)
                    image = Image.open(io.BytesIO(png)).convert("RGBA")
                    if resource == "wide":
                        self.assertEqual(image.size, (256, 128))
                        self.assertEqual(image.getpixel((0, 0)), (255, 0, 0, 255))
                    elif resource == "adaptive":
                        self.assertEqual(image.size, (256, 256))
                        self.assertEqual(image.getpixel((128, 128)), (255, 255, 255, 255))
                        self.assertNotEqual(image.getpixel((45, 128)), (255, 255, 255, 255))
                        self.assertEqual(image.getpixel((0, 0))[3], 0)
                    else:
                        self.assertIsNotNone(image.getbbox())
