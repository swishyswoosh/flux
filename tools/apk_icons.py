"""Publish 256px launcher images from the exact APKs in a signed Flux v1 catalog."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import tempfile
import zipfile

import catalog_format as catalog
import releases


SOURCE = Path(__file__).resolve().with_name("icon_renderer")
PACKAGE = "app.flux.iconrenderer"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=120, **kwargs)


def compile_renderer(work, build_tools, platform):
    """Build a disposable test harness using only the JDK and Android SDK."""
    classes = work / "classes"
    classes.mkdir()
    run(["javac", "--release", "8", "-classpath", platform, "-d", classes, SOURCE / "Renderer.java"])
    run([build_tools / "d8", "--min-api", "26", "--lib", platform, "--output", work,
         classes / "app/flux/iconrenderer/Renderer.class"])
    apk = work / "renderer.apk"
    run([build_tools / "aapt2", "link", "-I", platform, "--manifest", SOURCE / "AndroidManifest.xml",
         "-o", apk])
    with zipfile.ZipFile(apk, "a") as output:
        output.write(work / "classes.dex", "classes.dex")
    # Only the short-lived instrumentation APK uses this disposable debug identity.
    key = work / "debug.p12"
    run(["keytool", "-genkeypair", "-storetype", "PKCS12", "-keystore", key, "-storepass", "android",
         "-alias", "debug", "-keyalg", "RSA", "-keysize", "2048", "-validity", "2",
         "-dname", "CN=Android Debug"], stdout=subprocess.DEVNULL)
    run([build_tools / "apksigner", "sign", "--ks", key, "--ks-pass", "pass:android", apk])
    return apk


def verified_launcher(entry, apk, build_tools):
    with apk.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != entry["sha256"]:
            raise ValueError(f"APK digest mismatch for {entry['id']}")
    found = releases.apk_metadata(apk, build_tools, min_sdk=entry["minSdk"])
    if any(found[field] != entry[field] for field in
           ("id", "versionCode", "versionName", "minSdk", "signerSha256")):
        raise ValueError(f"APK identity or version mismatch for {entry['id']}")
    badging = run([build_tools / "aapt2", "dump", "badging", apk], capture_output=True, text=True).stdout
    match = re.search(r"^launchable-activity: name='([^']+)'", badging, re.M)
    return match[1] if match else None


def validate_png(data):
    if len(data) < 33 or len(data) > 512 * 1024 or data[:8] != PNG_SIGNATURE or data[12:16] != b"IHDR":
        raise ValueError("renderer returned an invalid PNG")
    width, height = struct.unpack(">II", data[16:24])
    if not (0 < width <= 256 and 0 < height <= 256) or data[-8:-4] != b"IEND":
        raise ValueError("renderer returned an incomplete or oversized image")


def render_archive(adb, apk, entry, launcher):
    # adb's remote shell takes a command string. Quote the archive's activity
    # name as data; its contents are not controlled by the renderer.
    with apk.open("rb") as stream:
        run([*adb, "shell", "-T", shlex.join(["run-as", PACKAGE, "sh", "-c",
             "mkdir -p files && cat > files/release.apk && rm -f files/icon.png"])], stdin=stream)
    options = ["am", "instrument", "-w", "-e", "package", entry["id"]]
    if launcher:
        options.extend(["-e", "launcher", launcher])
    options.append(f"{PACKAGE}/.Renderer")
    result = run([*adb, "shell", shlex.join(options)], capture_output=True, text=True)
    if "INSTRUMENTATION_CODE: -1" not in result.stdout.splitlines():
        raise RuntimeError(f"Android could not render {entry['id']}: {result.stdout.strip()}")
    data = run([*adb, "exec-out", "run-as", PACKAGE, "cat", "files/icon.png"], capture_output=True).stdout
    validate_png(data)
    return data


def select_platform(sdk):
    platforms = []
    for jar in (sdk / "platforms").glob("android-*/android.jar"):
        version = jar.parent.name.removeprefix("android-")
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version):
            platforms.append((tuple(map(int, version.split("."))), jar))
    if not platforms:
        raise ValueError("no released Android SDK platform installed")
    return max(platforms)[1]


def generate(feed, pages, build_tools, sdk, serial):
    apps = catalog.verified(catalog.read_bounded(feed), releases.ROOT / releases.PUBLIC_KEY)["apps"]
    if not re.fullmatch(r"emulator-[0-9]+", serial):
        raise ValueError("ANDROID_SERIAL must identify a disposable Android Emulator")
    adb = [sdk / "platform-tools/adb", "-s", serial]
    emulator = run([*adb, "shell", "getprop", "ro.kernel.qemu"], capture_output=True, text=True)
    if emulator.stdout.strip() != "1":
        raise ValueError("selected Android device is not an emulator")
    icons = pages / "icons"
    icons.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        harness = compile_renderer(work, build_tools, select_platform(sdk))
        run([*adb, "install", harness])  # No replacement of an existing package.
        try:
            for app in apps:
                apk = work / "release.apk"
                subprocess.run(["curl", "--disable", "--fail", "--silent", "--show-error", "--location", "--retry", "2",
                                "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
                                "--max-filesize", str(releases.MAX_APK), "--output", apk, app["url"]],
                               check=True, timeout=360)
                launcher = verified_launcher(app, apk, build_tools)
                manifest = run([build_tools / "aapt2", "dump", "permissions", apk],
                               capture_output=True, text=True).stdout
                permissions = sorted(set(re.findall(r"^uses-permission[^:]*: name='([^']+)'", manifest, re.M)))
                (pages / (app["id"] + ".permissions.json")).write_text(json.dumps(permissions))
                png = render_archive(adb, apk, app, launcher)
                output = icons / (app["sha256"] + ".png")
                catalog.write_output(output, png)
                output.chmod(0o644)
        finally:
            run([*adb, "uninstall", PACKAGE])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", required=True, type=Path)
    parser.add_argument("--pages", required=True, type=Path)
    parser.add_argument("--build-tools", required=True, type=Path)
    args = parser.parse_args()
    generate(args.catalog, args.pages, args.build_tools.resolve(), Path(os.environ["ANDROID_HOME"]),
             os.environ["ANDROID_SERIAL"])
