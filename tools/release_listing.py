"""Collect storefront material from the source revision of a catalog APK."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import quote

from releases import release_path


def fetch(url, limit):
    result = subprocess.run(["curl", "--disable", "--fail", "--silent", "--show-error",
                             "--retry", "2", "--max-time", "60", "--proto", "=https",
                             "--max-filesize", str(limit), url], check=True, capture_output=True)
    if len(result.stdout) > limit:
        raise ValueError("Release metadata exceeds size limit")
    return result.stdout


def collect(app, directory, read=fetch, *, listing_screenshots=()):
    owner, repo, tag, filename = release_path(app)
    project = f"https://github.com/{owner}/{repo}"
    api = f"https://api.github.com/repos/{owner}/{repo}"
    def get(endpoint):
        if read is fetch and os.environ.get("GH_TOKEN"):
            data = subprocess.check_output(["gh", "api", "--hostname", "github.com",
                                            f"repos/{owner}/{repo}/{endpoint}"], timeout=60)
        else:
            data = read(f"{api}/{endpoint}", 8 * 1024 * 1024)
        return json.loads(data)

    release = get("releases/tags/" + tag)
    asset, = [a for a in release["assets"] if a["name"] == filename]
    if (release["draft"] or release["prerelease"] or release["tag_name"] != tag
            or asset["browser_download_url"] != app["url"] or (asset.get("digest") and asset["digest"] != "sha256:" + app["sha256"])):
        raise ValueError("Release metadata differs from catalog APK")
    commit = get("commits/" + tag)["sha"]
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("Expected a Git commit ID")
    tree = get(f"git/trees/{commit}?recursive=1")
    if tree["truncated"]:
        raise ValueError("Incomplete release metadata tree")
    files = {item["path"] for item in tree["tree"] if item["mode"] in ("100644", "100755")}
    def blob(path, limit):
        return read(f"https://raw.githubusercontent.com/{owner}/{repo}/{commit}/{quote(path)}", limit)
    def field(path, fallback):
        return (blob(path, 128 * 1024).decode().strip() or fallback) if path in files else fallback

    shots = []
    pictures = sorted(path for path in files if Path(path).parent.as_posix() == "docs/screenshots"
                      and Path(path).suffix.lower() in (".png", ".jpg", ".jpeg"))
    for path in (() if listing_screenshots else pictures):
        ext = Path(path).suffix.lower()
        limit = 8 * 1024 * 1024
        data = blob(path, limit)
        pointer = re.fullmatch(rb"version https://git-lfs.github.com/spec/v1\noid sha256:([0-9a-f]{64})\nsize ([1-9][0-9]{0,9})\n", data)
        if pointer:
            size = int(pointer[2])
            if size > limit:
                raise ValueError("Release screenshot exceeds size limit")
            data = read(f"https://media.githubusercontent.com/media/{owner}/{repo}/{commit}/{quote(path)}", size)
            if len(data) != size or hashlib.sha256(data).hexdigest().encode() != pointer[1]:
                raise ValueError("Screenshot differs from release LFS pointer")
        if not data.startswith(b"\x89PNG\r\n\x1a\n" if ext == ".png" else b"\xff\xd8\xff"):
            raise ValueError("Invalid screenshot format")
        name = f"screen-{len(shots) + 1}{ext}"
        (directory / name).write_bytes(data)
        shots.append(name)
    license_path = next((p for p in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING") if p in files), None)
    return dict(title=app["name"], summary=app["summary"], description=field("docs/description.txt", ""),
                screenshots=shots, notes=release["body"] or "",
                date=release["published_at"][:10], size=asset["size"], publisher=owner, project=project,
                release=f"{project}/releases/tag/{tag}", source=f"{project}/tree/{commit}",
                license=f"{project}/blob/{commit}/{license_path}" if license_path else None)
