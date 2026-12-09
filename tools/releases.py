"""Build a signed Pages feed from the stable APK releases approved in its bootstrap."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import catalog_format as catalog


ROOT = Path(__file__).resolve().parents[1]
MAX_APK = 256 * 1024 * 1024
PUBLIC_KEY = "catalog/publisher.pub"


def apk_metadata(apk, tools):
    def output(name, *args):
        return subprocess.check_output([tools / name, *args, apk], text=True, timeout=90)

    certs = output("apksigner", "verify", "--verbose", "--print-certs")
    fingerprints = set(re.findall(r"^.*Signer(?: #\d+)?:? certificate SHA-256 digest: ([a-fA-F0-9]{64})$", certs, re.M | re.I))
    if len(fingerprints) != 1:
        raise ValueError("expected one verified APK signing certificate")
    badging = output("aapt2", "dump", "badging")
    package = next((line for line in badging.splitlines() if line.startswith("package: ")), "")
    fields = dict(re.findall(r"(\w+)='([^']*)'", package))
    sdk = re.search(r"^(?:minSdkVersion|sdkVersion):'(\d+)'", badging, re.M)
    if not sdk or not {"name", "versionCode", "versionName"} <= fields.keys() or "split" in fields:
        raise ValueError("expected a standalone APK with package and version information")
    version = int(fields["versionCode"]) | (int(fields.get("versionCodeMajor", "0")) << 32)
    with apk.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return dict(id=fields["name"], versionCode=version, versionName=fields["versionName"],
                minSdk=int(sdk[1]), sha256=digest, signerSha256=fingerprints.pop().lower())


def release_path(entry):
    match = catalog.RELEASE_URL.fullmatch(entry["url"])
    if not match:
        raise ValueError("invalid GitHub release URL")
    return match.groups()


def source_patterns(seed):
    owner, repo, tag, filename = release_path(seed)
    version = seed["versionName"]
    if tag.count(version) != 1 or filename.count(version) != 1:
        raise ValueError(f"cannot identify version in release path for {seed['id']}")
    head, tail = tag.split(version)
    tag_pattern = re.compile(re.escape(head) + r"([a-zA-Z0-9_.~-]+)" + re.escape(tail))
    return owner, repo, tag_pattern, filename.split(version)


def candidates(seed, previous, releases):
    owner, repo, tags, (prefix, suffix) = source_patterns(seed)
    previous_tag = release_path(previous)[2]
    for release in releases:
        if release["draft"] or release["prerelease"]:
            continue
        tag = release["tag_name"]
        version = tags.fullmatch(tag)
        if not version:
            continue
        name = prefix + version[1] + suffix
        asset = next((a for a in release["assets"] if a["name"] == name and a["state"] == "uploaded"), None)
        if asset:
            url = f"https://github.com/{owner}/{repo}/releases/download/{tag}/{name}"
            if asset["browser_download_url"] != url or not 0 < asset["size"] <= MAX_APK:
                raise ValueError(f"invalid GitHub release asset for {seed['id']}")
            yield version[1], url, asset
        if tag == previous_tag:
            if not asset:
                raise ValueError(f"published release asset missing for {seed['id']}")
            return
    raise ValueError(f"published release missing on GitHub for {seed['id']}")


def update_entry(seed, previous, releases, tools):
    best = {**previous, "name": seed["name"], "summary": seed["summary"]}
    if previous["signerSha256"] != seed["signerSha256"] or release_path(previous)[:2] != release_path(seed)[:2]:
        raise ValueError(f"publisher or source repository changed for {seed['id']}")
    for version, url, asset in candidates(seed, previous, releases):
        expected = asset.get("digest")
        if expected and not re.fullmatch(r"sha256:[0-9a-f]{64}", expected):
            raise ValueError("unsupported asset digest")
        if url == previous["url"] and expected == "sha256:" + previous["sha256"]:
            continue
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "release.apk"
            subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location", "--retry", "2",
                            "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
                            "--max-filesize", str(MAX_APK), "--output", str(apk), url], check=True)
            if apk.stat().st_size != asset["size"]:
                raise ValueError("truncated APK download")
            found = apk_metadata(apk, tools)
        if expected and "sha256:" + found["sha256"] != expected:
            raise ValueError("APK digest differs from GitHub")
        if (found["id"], found["signerSha256"], found["versionName"]) != (seed["id"], seed["signerSha256"], version):
            raise ValueError(f"unexpected APK identity for {url}")
        if url == previous["url"] and found["sha256"] != previous["sha256"]:
            # Keep a verified upgrade when its predecessor's download has changed.
            if best["versionCode"] > max(previous["versionCode"], found["versionCode"]):
                continue
            raise ValueError(f"published APK replaced at {url}")
        if found["versionCode"] == best["versionCode"] and found["sha256"] != best["sha256"]:
            raise ValueError(f"conflicting APKs with the same version code for {seed['id']}")
        if found["versionCode"] > best["versionCode"]:
            best = {**best, **found, "url": url}
    return best


def baseline(url, public, bootstrap, initialize):
    request = Request(url + "?check=" + str(time.time_ns()), headers={"Cache-Control": "no-cache"})
    try:
        with urlopen(request, timeout=30) as response:
            data = response.read(catalog.LIMIT + 1)
    except HTTPError as error:
        if initialize and error.code == 404:
            return bootstrap, None
        raise
    if len(data) > catalog.LIMIT:
        raise ValueError("live catalog exceeds size limit")
    live = catalog.verified(data, public)
    if live["revision"] == bootstrap["revision"] and live != bootstrap:
        raise ValueError("live catalog conflicts with the signed bootstrap")
    return live, data


def listing_sources(seeds):
    directory = ROOT / "catalog/entries"
    if {p.stem for p in directory.glob("*.md")} != {app["id"] for app in seeds}:
        raise ValueError("Markdown listings must match the signed bootstrap package IDs")
    for app in seeds:
        name, summary, _ = listing_text(directory / (app["id"] + ".md"))
        yield {**app, "name": name, "summary": summary}


def listing_text(path):
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    if len(lines) < 3 or not lines[0].startswith("# ") or lines[1].strip():
        raise ValueError(f"Expected a title, blank line and description in {path.name}")
    keywords = ""
    if lines[-1].startswith("Keywords:"):
        terms = [term.strip() for term in lines.pop()[len("Keywords:"):].split(",")]
        if not all(terms):
            raise ValueError(f"Empty keyword in {path.name}")
        keywords = " ".join(terms)
    name = lines[0][2:].strip()
    summary = " ".join(line.strip() for line in lines[2:] if line.strip())
    if not name or not summary:
        raise ValueError(f"Missing listing text in {path.name}")
    return name, summary, keywords


def discover(args):
    public = ROOT / PUBLIC_KEY
    signed_seed = catalog.read_bounded(ROOT / "catalog/catalog.json")
    seed = catalog.verified(signed_seed, public)
    live, live_envelope = baseline((ROOT / "catalog/url.txt").read_text().strip(), public, seed, args.initialize)
    if args.self_only:
        if live_envelope is None or live["revision"] < seed["revision"]:
            raise ValueError("expected a current signed app catalog")
        if {app["id"] for app in live["apps"]} != {app["id"] for app in seed["apps"]}:
            raise ValueError("live listing set differs from approved apps")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("signed_catalog=" + catalog.b64(live_envelope), file=output)
        return
    installed = {entry["id"]: entry for entry in live["apps"]}
    repos = {}
    entries = []
    for app in listing_sources(seed["apps"]):
        owner, repo, _, _ = release_path(app)
        endpoint = f"repos/{owner}/{repo}/releases?per_page=100"
        if endpoint not in repos:
            pages = json.loads(subprocess.check_output([args.gh, "api", "--paginate", "--slurp", endpoint], timeout=120))
            repos[endpoint] = sorted((release for page in pages for release in page),
                                     key=lambda release: release.get("published_at") or "", reverse=True)
        entries.append(update_entry(app, installed.get(app["id"], app), repos[endpoint], args.build_tools))
    if live_envelope is not None and entries == live["apps"] and live["revision"] >= seed["revision"]:
        if args.refresh_page:
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                print("signed_catalog=" + catalog.b64(live_envelope), file=output)
        print(f"Catalog revision {live['revision']} is current.")
        return
    revision = max(int(time.time()), live["revision"] + 1, seed["revision"] + 1)
    if live_envelope is None and entries == seed["apps"]:
        revision = seed["revision"]
        # Clients compare the exact payload when two envelopes carry the same revision.
        payload = catalog.decode64(catalog.parse(signed_seed)["payload"], "bootstrap payload")
    else:
        payload = catalog.encode(catalog.validate_catalog({"schema": 1, "revision": revision, "apps": entries}))
    if args.output:
        catalog.write_output(args.output, payload)
    else:
        # A single base64 value crosses jobs. APK inspection has no access to the signing secret.
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("payload=" + catalog.b64(payload), file=output)
    print(f"Prepared revision {revision} with {len(entries)} listings.")


FLUX_SIGNER = "dbb4c1a8851c313d93719bb9baf2c1dfbacdcac06f7ee6611b6cb9c06259376a"
FLUX_RELEASES = "https://github.com/swishyswoosh/flux/releases/download/"


def validate_self(doc):
    catalog.validate_catalog(doc)
    if len(doc["apps"]) != 1:
        raise ValueError("expected one Flux release")
    app = doc["apps"][0]
    version = app["versionName"]
    if (app["id"] != "app.flux" or app["signerSha256"] != FLUX_SIGNER
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
            or app["url"] != f"{FLUX_RELEASES}v{version}/flux.apk"
            or doc["revision"] != app["versionCode"]):
        raise ValueError("unexpected Flux release identity or version")


def discover_self(args):
    release = json.loads(subprocess.check_output(
        ["gh", "api", "repos/swishyswoosh/flux/releases/latest"], timeout=60))
    tag = release["tag_name"]
    if release["draft"] or release["prerelease"] or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("expected a stable Flux release")
    asset, = [a for a in release["assets"] if a["name"] == "flux.apk" and a["state"] == "uploaded"]
    url = f"{FLUX_RELEASES}{tag}/flux.apk"
    if asset["browser_download_url"] != url or not 0 < asset["size"] <= MAX_APK:
        raise ValueError("invalid Flux release asset")
    with tempfile.TemporaryDirectory() as directory:
        apk = Path(directory) / "flux.apk"
        subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location", "--retry", "2",
                        "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
                        "--max-filesize", str(MAX_APK), "--output", str(apk), url], check=True)
        entry = apk_metadata(apk, args.build_tools)
        if apk.stat().st_size != asset["size"] or asset["digest"] != "sha256:" + entry["sha256"]:
            raise ValueError("Flux download differs from the release asset")
    entry.update(name="Flux", summary="Flux store update.", url=url)
    doc = dict(schema=1, revision=entry["versionCode"], apps=[entry])
    validate_self(doc)
    url = (ROOT / "catalog/url.txt").read_text().strip().rsplit("/", 1)[0] + "/flux-update.json"
    live, envelope = baseline(url, ROOT / PUBLIC_KEY, doc, True)
    validate_self(live)
    if live["revision"] > doc["revision"]:
        raise ValueError("latest release is older than the published Flux update")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print("self_changed=" + str(envelope is None or doc != live).lower(), file=output)
        print("self_payload=" + catalog.b64(catalog.encode(doc)), file=output)


def sign(args):
    public = ROOT / PUBLIC_KEY
    payload = catalog.decode64(os.environ["CATALOG_PAYLOAD"], "candidate catalog")
    proposed = catalog.validate_catalog(catalog.parse(payload))
    if args.self_update:
        validate_self(proposed)
    else:
        seeds = catalog.verified(catalog.read_bounded(ROOT / "catalog/catalog.json"), public)["apps"]
        if [a["id"] for a in proposed["apps"]] != [a["id"] for a in seeds]:
            raise ValueError("candidate listing set differs from approved apps")
        for app, seed in zip(proposed["apps"], listing_sources(seeds)):
            owner, repo, tags, (prefix, suffix) = source_patterns(seed)
            aowner, arepo, tag, filename = release_path(app)
            match = tags.fullmatch(tag)
            if ((aowner, arepo) != (owner, repo) or not match or app["versionName"] != match[1]
                    or filename != prefix + match[1] + suffix or app["versionCode"] < seed["versionCode"]
                    or any(app[k] != seed[k] for k in ("name", "summary", "signerSha256"))):
                raise ValueError(f"candidate outside approved source for {app['id']}")
    sign_payload(payload, public, args.out)


def search_catalog(args):
    public = ROOT / PUBLIC_KEY
    doc = catalog.verified(catalog.read_bounded(args.directory / "catalog.json"), public)
    for app in doc["apps"]:
        _, _, keywords = listing_text(ROOT / "catalog/entries" / (app["id"] + ".md"))
        if keywords:
            app["keywords"] = keywords
    doc["schema"] = 2
    doc["revision"] = max(doc["revision"] + 1, time.time_ns() // 1000000)
    sign_payload(catalog.encode(doc), public, args.directory / "catalog-search.json", schema=2)


def sign_payload(payload, public, out, schema=1):
    with tempfile.TemporaryDirectory() as directory:
        key = Path(directory) / "catalog.key"
        key.write_text(os.environ.pop("CATALOG_SIGNING_KEY"))
        key.chmod(0o600)
        if catalog.public_der(key, private=True) != catalog.public_der(public):
            raise ValueError("catalog signing key differs from the pinned public key")
        signature = catalog.openssl("dgst", "-sha256", "-sign", key, data=payload)
    envelope = catalog.encode({"payload": catalog.b64(payload), "signature": catalog.b64(signature)})
    catalog.verified(envelope, public, schema=schema)
    catalog.write_output(out, envelope)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    d = commands.add_parser("discover")
    d.add_argument("--self-only", action="store_true", help="reuse the verified live catalog for a Flux release")
    d.add_argument("--initialize", action="store_true", help="accept a missing Pages feed on the first deployment")
    d.add_argument("--refresh-page", action="store_true", help="publish the page when the catalog is current")
    d.add_argument("--build-tools", type=Path, required=True)
    d.add_argument("--gh", default="gh")
    d.add_argument("--output", type=Path)
    d.set_defaults(run=discover)
    f = commands.add_parser("discover-self")
    f.add_argument("--build-tools", type=Path, required=True)
    f.set_defaults(run=discover_self)
    s = commands.add_parser("sign")
    s.add_argument("--self-update", action="store_true")
    s.add_argument("--out", type=Path, required=True)
    s.set_defaults(run=sign)
    search = commands.add_parser("search-catalog")
    search.add_argument("directory", type=Path)
    search.set_defaults(run=search_catalog)
    options = parser.parse_args()
    options.run(options)
