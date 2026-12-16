"""Build a signed Pages feed from the stable APK releases approved in Markdown listings."""
import argparse
from dataclasses import dataclass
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


def apk_metadata(apk, tools, *, min_sdk=None):
    def output(name, *args):
        return subprocess.check_output([tools / name, *args, apk], text=True, timeout=90)

    platforms = ["--min-sdk-version", str(min_sdk)] if min_sdk is not None else []
    certs = output("apksigner", "verify", "--verbose", "--print-certs", *platforms)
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
                minSdk=max(int(sdk[1]), min_sdk or 1), sha256=digest, signerSha256=fingerprints.pop().lower())


def release_path(entry):
    match = catalog.RELEASE_URL.fullmatch(entry["url"])
    if (not match or any(part in (".", "..") for part in match.groups())
            or match[3].lower() in {"latest", "nightly", "current"}):
        raise ValueError("invalid GitHub release URL")
    return match.groups()


def source_patterns(seed):
    owner, repo, tag, filename = release_path(seed)
    version = seed["versionName"]
    if tag.count(version) == 1:
        head, tail = tag.split(version)
        tags = re.compile(re.escape(head) + r"([a-zA-Z0-9_.~-]+)" + re.escape(tail))
    else:
        # Some publishers tag builds independently of the Android version name.
        tokens = re.split(r"([0-9]+)", tag)
        tags = re.compile("".join(r"[0-9]+" if token.isdigit() else re.escape(token) for token in tokens))
    return owner, repo, tags, filename


def candidate_versions(seed, url):
    owner, repo, tags, filename = source_patterns(seed)
    aowner, arepo, tag, asset = release_path({"url": url})
    match = tags.fullmatch(tag)
    if (aowner, arepo) != (owner, repo) or not match:
        raise ValueError("release outside approved source")
    versions = {"versionName": match[1]} if tags.groups else {}
    if filename.count(seed["versionName"]) == 1:
        head, tail = filename.split(seed["versionName"])
        asset_match = re.fullmatch(re.escape(head) + r"([a-zA-Z0-9_.~-]+)" + re.escape(tail), asset)
        if not asset_match or ("versionName" in versions and asset_match[1] != versions["versionName"]):
            raise ValueError("release outside approved asset pattern")
        versions["versionName"] = asset_match[1]
    else:
        code = str(seed["versionCode"])
        fields = re.split(r"(?<![a-zA-Z0-9])" + code + r"(?![a-zA-Z0-9])", filename)
        if len(fields) == 2:
            head, tail = fields
            asset_match = re.fullmatch(re.escape(head) + r"([1-9][0-9]{0,18})" + re.escape(tail), asset)
            if not asset_match:
                raise ValueError("release outside approved asset pattern")
            versions["versionCode"] = int(asset_match[1])
        elif filename != asset:
            raise ValueError("release outside approved asset pattern")
    return versions


def stable_assets(releases):
    for release in releases:
        if not release["draft"] and not release["prerelease"]:
            yield release["tag_name"], release["assets"]


def checked_asset(owner, repo, tag, asset):
    url = f"https://github.com/{owner}/{repo}/releases/download/{tag}/{asset['name']}"
    if asset["browser_download_url"] != url or not 0 < asset["size"] <= MAX_APK:
        raise ValueError("invalid GitHub release asset")


def candidates(seed, previous, releases):
    owner, repo, _, _ = release_path(seed)
    previous_tag = release_path(previous)[2]
    for tag, assets in stable_assets(releases):
        matched = False
        for asset in assets:
            if asset["state"] != "uploaded":
                continue
            url = f"https://github.com/{owner}/{repo}/releases/download/{tag}/{asset['name']}"
            try:
                versions = candidate_versions(seed, url)
            except ValueError:
                continue
            checked_asset(owner, repo, tag, asset)
            if url == previous["url"]:
                matched = True
            yield versions, url, asset
        if tag == previous_tag:
            if not matched:
                raise ValueError(f"published release asset missing for {seed['id']}")
            return
    raise ValueError(f"published release missing on GitHub for {seed['id']}")


def exact_asset(url, releases):
    owner, repo, tag, filename = release_path({"url": url})
    for found_tag, assets in stable_assets(releases):
        if found_tag == tag:
            for asset in assets:
                if asset["state"] == "uploaded" and asset["name"] == filename:
                    checked_asset(owner, repo, tag, asset)
                    return asset
    raise ValueError(f"approved release asset missing: {url}")


def inspect_asset(url, asset, tools, *, source_floor=None):
    with tempfile.TemporaryDirectory() as directory:
        apk = Path(directory) / "release.apk"
        subprocess.run(["curl", "--disable", "--fail", "--silent", "--show-error", "--location", "--retry", "2",
                        "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
                        "--max-filesize", str(MAX_APK), "--output", str(apk), url], check=True)
        if apk.stat().st_size != asset["size"]:
            raise ValueError("truncated APK download")
        try:
            found = apk_metadata(apk, tools)
        except subprocess.CalledProcessError as failure:
            # A prior release may require a newer verifier than its manifest minimum.
            if source_floor is None or Path(failure.cmd[0]).name != "apksigner":
                raise
            found = apk_metadata(apk, tools, min_sdk=source_floor)
    if asset.get("digest") and "sha256:" + found["sha256"] != asset["digest"]:
        raise ValueError("APK digest differs from GitHub")
    return found


def enroll(source, releases, tools):
    asset = exact_asset(source["url"], releases)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", asset.get("digest") or ""):
        raise ValueError("enrollment requires a GitHub SHA-256 asset digest")
    found = inspect_asset(source["url"], asset, tools)
    if found["id"] != source["id"]:
        raise ValueError("unexpected enrollment APK package")
    entry = {**found, **source}
    entry.pop("signerChangeSha256", None)
    return entry


def changing_signer(previous, source):
    return (previous is not None and "signerChangeSha256" in source
            and previous.get("developerKey") != source.get("developerKey"))


def check_signer_change(previous, source, entry):
    versions = candidate_versions(previous, entry["url"])
    if (not source.get("developerKey") or entry.get("developerKey") != source["developerKey"]
            or entry["id"] != previous["id"] or entry["url"] != source["url"]
            or entry["url"] == previous["url"] or entry["versionCode"] <= previous["versionCode"]
            or entry["sha256"] != source["signerChangeSha256"]
            or any(entry[k] != value for k, value in versions.items())):
        raise ValueError("release differs from approved signer change")


def replacement(previous, source):
    """Match an explicit replacement to its exact published predecessor."""
    path = ROOT / "catalog/replacements" / (source["id"] + ".json")
    if not path.is_file():
        return None
    record = catalog.parse(catalog.read_bounded(path))
    catalog.fields(record, {"url", "versionName", "versionCode", "previousSha256",
                           "previousSignerSha256", "sha256", "signerSha256", "minSdk",
                           "developerKeySha256"}, "release replacement")
    for field in ("previousSha256", "previousSignerSha256", "sha256", "signerSha256",
                  "developerKeySha256"):
        if not isinstance(record[field], str) or not re.fullmatch(r"[0-9a-f]{64}", record[field]):
            raise ValueError("replacement requires exact SHA-256 hashes")
    catalog.integer(record["versionCode"], catalog.LONG_MAX, "replacement version code")
    catalog.integer(record["minSdk"], catalog.INT_MAX, "replacement minimum SDK")
    if record["sha256"] == record["previousSha256"]:
        raise ValueError("replacement must identify different APK bytes")
    if any(previous[k] != record[k] for k in ("url", "versionName", "versionCode")):
        return None
    developer = source.get("developerKey")
    if (not developer or developer != previous.get("developerKey")
            or hashlib.sha256(catalog.decode64(developer, "developer key")).hexdigest() != record["developerKeySha256"]):
        raise ValueError("replacement developer key differs from enrollment")
    if all(previous[k] == record[k] for k in ("sha256", "signerSha256", "minSdk")):
        return None
    if (previous["sha256"] != record["previousSha256"]
            or previous["signerSha256"] != record["previousSignerSha256"]):
        raise ValueError("replacement does not match the published predecessor")
    return record


def replacement_assets(record, releases):
    apk = exact_asset(record["url"], releases)
    if apk.get("digest") != "sha256:" + record["sha256"]:
        raise ValueError("replacement differs from approved release digests")
    return apk


def inspect_replacement(previous, source, record, releases, tools):
    asset = replacement_assets(record, releases)
    with tempfile.TemporaryDirectory() as directory:
        apk = Path(directory) / "release.apk"
        subprocess.run(["curl", "--disable", "--fail", "--silent", "--show-error", "--location",
                        "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
                        "--max-filesize", str(asset["size"]), "--output", str(apk),
                        asset["browser_download_url"]], check=True)
        if apk.stat().st_size != asset["size"] or hashlib.sha256(apk.read_bytes()).hexdigest() != record["sha256"]:
            raise ValueError("replacement download differs from approved bytes")
        found = apk_metadata(apk, tools, min_sdk=record["minSdk"])
        if found["id"] != source["id"] or any(found[k] != record[k] for k in
                ("versionName", "versionCode", "minSdk", "sha256", "signerSha256")):
            raise ValueError("replacement APK identity differs from approval")
    return {**previous, **found, "name": source["name"], "summary": source["summary"]}


def update_entry(seed, previous, releases, tools):
    best = {**previous, "name": seed["name"], "summary": seed["summary"]}
    if previous["signerSha256"] != seed["signerSha256"] or release_path(previous)[:2] != release_path(seed)[:2]:
        raise ValueError(f"publisher or source repository changed for {seed['id']}")
    for versions, url, asset in candidates(seed, previous, releases):
        expected = asset.get("digest")
        if (expected or url != previous["url"]) and not re.fullmatch(r"sha256:[0-9a-f]{64}", expected or ""):
            raise ValueError("a new release requires a GitHub SHA-256 asset digest")
        if url == previous["url"] and expected == "sha256:" + previous["sha256"]:
            continue
        found = inspect_asset(url, asset, tools, source_floor=previous["minSdk"])
        if (found["id"] != seed["id"] or found["signerSha256"] != seed["signerSha256"]
                or any(found[k] != value for k, value in versions.items())):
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


def listing_sources():
    for path in sorted((ROOT / "catalog/entries").glob("*.md")):
        if not catalog.PACKAGE_ID.fullmatch(path.stem):
            raise ValueError(f"invalid package ID in {path.name}")
        listing = listing_text(path)
        source = dict(id=path.stem, url=listing.apk, name=listing.name, summary=listing.summary)
        if listing.developer_key:
            source["developerKey"] = listing.developer_key
        if listing.signer_change_sha256:
            source["signerChangeSha256"] = listing.signer_change_sha256
        yield source


def published_catalog(public, initialize):
    url = (ROOT / "catalog/url.txt").read_text().strip()
    bootstrap = {"schema": 1, "revision": 0, "apps": []}
    if initialize and os.environ.get("CATALOG_BOOTSTRAP"):
        bootstrap = catalog.verified(os.environ["CATALOG_BOOTSTRAP"].encode("utf-8"), public)
    live, raw = baseline(url, public, bootstrap, True)
    if raw is None and not (initialize and os.environ.get("CATALOG_BOOTSTRAP")):
        # Carry forward the verified releases on the first deployment under the new pin.
        old_url = url.replace("/feeds/current/", "/feeds/ml-dsa-87/")
        live, _ = baseline(old_url, ROOT / "catalog/legacy.pub", bootstrap, False)
    return live, raw


def approved_sources(live):
    published = {app["id"]: app for app in live["apps"]}
    for source in listing_sources():
        previous = published.get(source["id"])
        if previous:
            candidate_versions(previous, source["url"])
        yield source, previous


@dataclass(frozen=True)
class Listing:
    name: str
    summary: str
    apk: str
    category: str
    keywords: str
    screenshots: tuple
    developer_key: str = ""
    signer_change_sha256: str = ""


def listing_text(path):
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    if len(lines) < 3 or not lines[0].startswith("# ") or lines[1].strip():
        raise ValueError(f"Expected a title, blank line and description in {path.name}")
    developer_key = ""
    if lines[-1].startswith("Developer key:"):
        value = lines.pop().removeprefix("Developer key:").strip()
        if value != "pending":
            developer_key = catalog.developer_key(value)
    signer_change_sha256 = ""
    if lines[-1].startswith("Signer change APK SHA-256:"):
        signer_change_sha256 = lines.pop().removeprefix("Signer change APK SHA-256:").strip()
        if not developer_key or not re.fullmatch(r"[0-9a-f]{64}", signer_change_sha256):
            raise ValueError(f"Expected a developer key and signer change APK digest in {path.name}")
    keywords = ""
    if lines[-1].startswith("Keywords:"):
        terms = [term.strip() for term in lines.pop()[len("Keywords:"):].split(",")]
        if not all(terms):
            raise ValueError(f"Empty keyword in {path.name}")
        keywords = " ".join(terms)
    if not lines or not lines[-1].startswith("Category:"):
        raise ValueError(f"Expected a category in {path.name}")
    category = lines.pop()[len("Category:"):].strip()
    if not lines or not lines[-1].startswith("APK:"):
        raise ValueError(f"Expected an APK release URL in {path.name}")
    apk = lines.pop()[len("APK:"):].strip()
    release_path({"url": apk})
    if not category or any(line.startswith(("APK:", "Category:", "Keywords:", "Developer key:", "Signer change APK SHA-256:")) for line in lines):
        raise ValueError(f"Invalid listing metadata in {path.name}")
    name = lines[0][2:].strip()
    screenshots = []
    paragraphs = []
    for line in lines[2:]:
        line = line.strip()
        if line.startswith("!["):
            match = re.fullmatch(r"!\[([^\]]*)\]\((https://[^\s<>]+)\)", line)
            if not match:
                raise ValueError(f"Expected a Markdown image with an HTTPS URL in {path.name}")
            screenshots.append(match.groups())
        elif line:
            paragraphs.append(line)
    summary = " ".join(paragraphs)
    if not name or not summary:
        raise ValueError(f"Missing listing text in {path.name}")
    return Listing(name, summary, apk, category, keywords, tuple(screenshots), developer_key, signer_change_sha256)


def discover(args):
    public = ROOT / PUBLIC_KEY
    live, live_envelope = published_catalog(public, args.initialize)
    sources = list(approved_sources(live))
    if args.self_only:
        if {app["id"] for app in live["apps"]} != {source["id"] for source, _ in sources}:
            raise ValueError("live listing set differs from approved apps")
        if live_envelope is None:
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                print("payload=" + catalog.b64(catalog.encode(live)), file=output)
            return
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("signed_catalog=" + catalog.b64(live_envelope), file=output)
        return
    repos = {}
    entries = []
    for app, previous in sources:
        owner, repo, _, _ = release_path(app)
        endpoint = f"repos/{owner}/{repo}/releases?per_page=100"
        if endpoint not in repos:
            pages = json.loads(subprocess.check_output([args.gh, "api", "--hostname", "github.com", "--paginate", "--slurp", endpoint], timeout=120))
            repos[endpoint] = sorted((release for page in pages for release in page),
                                     key=lambda release: release.get("published_at") or "", reverse=True)
        if changing_signer(previous, app):
            entry = enroll(app, repos[endpoint], args.build_tools)
            check_signer_change(previous, app, entry)
            entries.append(entry)
        elif previous:
            trusted = {**previous, "name": app["name"], "summary": app["summary"]}
            correction = replacement(previous, app)
            entry = (inspect_replacement(previous, app, correction, repos[endpoint], args.build_tools)
                     if correction else update_entry(trusted, previous, repos[endpoint], args.build_tools))
            entry.pop("developerKey", None)
            if "developerKey" in app:
                entry["developerKey"] = app["developerKey"]
            entries.append(entry)
        else:
            entries.append(enroll(app, repos[endpoint], args.build_tools))
    if live_envelope is not None and entries == live["apps"]:
        if args.refresh_page:
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                print("signed_catalog=" + catalog.b64(live_envelope), file=output)
        print(f"Catalog revision {live['revision']} is current.")
        return
    revision = max(int(time.time()), live["revision"] + 1)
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
        live, _ = published_catalog(public, args.initialize)
        sources = list(approved_sources(live))
        if [a["id"] for a in proposed["apps"]] != [s["id"] for s, _ in sources]:
            raise ValueError("candidate listing set differs from approved apps")
        if proposed["revision"] <= live["revision"] and proposed != live:
            raise ValueError("candidate revision must increase")
        for app, (source, previous) in zip(proposed["apps"], sources):
            if app.get("developerKey") != source.get("developerKey"):
                raise ValueError("candidate developer key differs from approved Markdown")
            if any(app[k] != source[k] for k in ("name", "summary")):
                raise ValueError("candidate listing text differs from approved Markdown")
            if changing_signer(previous, source):
                check_signer_change(previous, source, app)
            elif previous:
                versions = candidate_versions(previous, app["url"])
                correction = replacement(previous, source)
                if correction:
                    expected = {**previous, **{k: correction[k] for k in
                                ("sha256", "signerSha256", "minSdk")},
                                "name": source["name"], "summary": source["summary"]}
                    if app != expected:
                        raise ValueError("candidate differs from approved replacement")
                    owner, repo, tag, _ = release_path(app)
                    with urlopen(f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{tag}", timeout=30) as response:
                        replacement_assets(correction, [json.load(response)])
                elif (any(app[k] != value for k, value in versions.items())
                        or app["versionCode"] < previous["versionCode"]
                        or app["signerSha256"] != previous["signerSha256"]
                        or ((app["url"] == previous["url"] or app["versionCode"] == previous["versionCode"])
                            and any(app[k] != previous[k] for k in catalog.ENTRY_FIELDS - {"name", "summary"}))):
                    raise ValueError(f"candidate outside approved source for {app['id']}")
            elif app["url"] != source["url"]:
                raise ValueError("first release must use the exact approved APK URL")
            if previous is None or previous["url"] != app["url"]:
                owner, repo, tag, _ = release_path(app)
                endpoint = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{tag}"
                with urlopen(endpoint, timeout=30) as response:
                    release = json.load(response)
                asset = exact_asset(app["url"], [release])
                if asset.get("digest") != "sha256:" + app["sha256"]:
                    raise ValueError("candidate checksum differs from approved release asset")
    sign_payload(payload, public, args.out)


def search_catalog(args):
    public = ROOT / PUBLIC_KEY
    doc = catalog.verified(catalog.read_bounded(args.directory / "catalog.json"), public)
    listings = {app["id"]: listing_text(ROOT / "catalog/entries" / (app["id"] + ".md")) for app in doc["apps"]}
    revision = max(doc["revision"] + 1, time.time_ns() // 1000000)
    for app in doc["apps"]:
        listing = listings[app["id"]]
        if not listing.signer_change_sha256 or app.get("developerKey") == listing.developer_key:
            app.pop("developerKey", None)
            if listing.developer_key:
                app["developerKey"] = listing.developer_key
        if listing.keywords:
            app["keywords"] = listing.keywords
    sign_payload(catalog.encode({**doc, "schema": 2, "revision": revision}), public,
                 args.directory / "catalog-search.json", schema=2)
    for app in doc["apps"]:
        app["category"] = listings[app["id"]].category
    sign_payload(catalog.encode({**doc, "schema": 3, "revision": revision + 1}), public,
                 args.directory / "catalog-listings.json", schema=3)


def export_categories(args):
    paths = sorted((ROOT / "catalog/entries").glob("*.md"))
    args.output.write_bytes(catalog.encode({p.stem: listing_text(p).category for p in paths}))


def flux_keystore():
    return Path(os.environ["RUNNER_TEMP"]) / "flux.p12"


def sign_payload(payload, public, out, signing_key=None, schema=1):
    if signing_key is None:
        signing_key = os.environ.get("CATALOG_SIGNING_KEY")
    if signing_key is None:
        signature = subprocess.check_output(["java", Path(__file__).with_name("SignFeed.java"), flux_keystore()],
                                            input=payload)
    else:
        signature = legacy_signature(payload, public, signing_key)
    envelope = catalog.encode({"payload": catalog.b64(payload), "signature": catalog.b64(signature)})
    catalog.verified(envelope, public, schema=schema)
    catalog.write_output(out, envelope)


def legacy_signature(payload, public, signing_key):
    with tempfile.TemporaryDirectory() as directory:
        key = Path(directory) / "catalog.key"
        key.write_text(signing_key)
        key.chmod(0o600)
        if catalog.public_der(key, private=True) != catalog.public_der(public):
            raise ValueError("catalog signing key differs from the pinned public key")
        return catalog.sign_payload_bytes(key, payload)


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
    s.add_argument("--initialize", action="store_true")
    s.add_argument("--self-update", action="store_true")
    s.add_argument("--out", type=Path, required=True)
    s.set_defaults(run=sign)
    search = commands.add_parser("search-catalog")
    search.add_argument("directory", type=Path)
    search.set_defaults(run=search_catalog)
    categories = commands.add_parser("export-categories", help="export the Android offline category snapshot")
    categories.add_argument("output", type=Path)
    categories.set_defaults(run=export_categories)
    options = parser.parse_args()
    options.run(options)
