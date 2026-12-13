"""Build the signed installation feed. Only the signing block leaves the temporary directory."""
import argparse
import hashlib
import os
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

import catalog_format as catalog
import releases


PACKAGES = {"app.droid.mech", "app.enduring"}
FEED = "catalog-install.json"


def fetch(url, path, limit):
    subprocess.run(["curl", "--disable", "--fail", "--silent", "--show-error", "--location",
                    "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
                    "--max-filesize", str(limit), "--output", path, url], check=True)


def prepare(entry, source, signature, work, tools, store, alias, fingerprint):
    if entry["id"] not in PACKAGES:
        raise ValueError("package outside publisher signing scope")
    key = work / "developer.der"
    key.write_bytes(catalog.decode64(catalog.developer_key(entry["developerKey"]), "developer key"))
    with source.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != entry["sha256"]:
            raise ValueError("source checksum differs from signed catalog")
    catalog.openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", key,
                    "-sigfile", signature, "-in", source)
    original = releases.apk_metadata(source, tools, min_sdk=entry["minSdk"])
    if any(original[k] != entry[k] for k in original):
        raise ValueError("source APK differs from signed catalog")
    manifest = subprocess.check_output([tools / "aapt2", "dump", "xmltree", source,
                                        "--file", "AndroidManifest.xml"], text=True)
    if "android:sharedUserId" in manifest or "0x0101000b" in manifest:
        raise ValueError("shared Android UID is incompatible with publisher signing")
    output, block = work / "install.apk", work / "block.bin"
    subprocess.run(["java", "-cp", tools / "lib/apksigner.jar", Path(__file__).with_name("SigningPatch.java"),
                    source, output, block, store, alias, fingerprint], check=True)
    installed = releases.apk_metadata(output, tools)
    if any(installed[k] != entry[k] for k in ("id", "versionName", "versionCode")):
        raise ValueError("reconstructed package identity differs")
    if installed["signerSha256"] != fingerprint or installed["minSdk"] > entry["minSdk"]:
        raise ValueError("incorrect installation certificate or SDK")
    return {**entry, "sourceMinSdk": entry["minSdk"], "minSdk": installed["minSdk"],
            "signingBlock": catalog.b64(block.read_bytes()), "publisherSigner": fingerprint,
            "installSha256": installed["sha256"]}


def previous_feed(public):
    # The previous verified block remains valid across metadata-only publishes.
    url = (releases.ROOT / "catalog/url.txt").read_text().strip().rsplit("/", 1)[0] + "/" + FEED
    try:
        with urlopen(url + '?check=' + str(time.time_ns()), timeout=30) as response:
            raw = response.read(catalog.LIMIT + 1)
    except HTTPError as error:
        if error.code == 404:
            return {"revision": 0, "apps": []}
        raise
    if len(raw) > catalog.LIMIT:
        raise ValueError("installation feed exceeds size limit")
    return catalog.verified(raw, public, schema=4)


def publish(args):
    public = releases.ROOT / releases.PUBLIC_KEY
    doc = catalog.verified(catalog.read_bounded(args.directory / "catalog-listings.json"), public, schema=3)
    prior = previous_feed(public)
    prior_apps = {item["id"]: item for item in prior["apps"]}
    fingerprint = releases.FLUX_SIGNER
    self_feed = catalog.verified(catalog.read_bounded(args.directory / "flux-update.json"), public)
    releases.validate_self(self_feed)
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        store = releases.flux_keystore()
        for i, entry in enumerate(doc["apps"]):
            if entry["id"] not in PACKAGES:
                continue
            previous = prior_apps.get(entry["id"])
            if previous and previous.get("publisherSigner") != fingerprint:
                raise ValueError("installation certificate rotation requires explicit migration")
            if (previous and previous["sourceMinSdk"] == entry["minSdk"]
                    and all(previous[k] == entry[k] for k in
                            ("sha256", "url", "versionName", "versionCode", "signerSha256", "developerKey"))):
                doc["apps"][i] = {**entry, **{k: previous[k] for k in
                                 ("sourceMinSdk", "minSdk", "signingBlock", "publisherSigner", "installSha256")}}
                continue
            source, sig = work / "source.apk", work / "source.sig"
            fetch(entry["url"], source, releases.MAX_APK)
            fetch(entry["url"] + ".sig", sig, 65536)
            doc["apps"][i] = prepare(entry, source, sig, work, args.build_tools, store,
                                     os.environ["PATCH_ALIAS"], fingerprint)
    doc.update(schema=4, revision=max(doc["revision"] + 1, prior["revision"] + 1))
    releases.sign_payload(catalog.encode(doc), public, args.directory / FEED,
                          schema=4)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--build-tools", required=True, type=Path)
    publish(parser.parse_args())
