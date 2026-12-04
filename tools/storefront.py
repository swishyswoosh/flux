"""Render the public storefront from the signed feed being deployed."""
from html import escape
from pathlib import Path
import shutil
import sys

from catalog_format import RELEASE_URL, read_bounded, verified

ROOT = Path(__file__).resolve().parents[1]


def listing(app):
    owner, repo, tag, _ = RELEASE_URL.fullmatch(app["url"]).groups()
    release = f"https://github.com/{owner}/{repo}/releases/tag/{tag}"
    return f"""<article>
<h2>{escape(app["name"])}</h2>
<small>Version {escape(app["versionName"])}</small>
<p>{escape(app["summary"])}</p>
<div class="links"><a href="{escape(release)}">Release notes</a>
<a href="{escape(app["url"])}">Download APK</a></div>
</article>"""


def render(destination):
    feed = verified(read_bounded(destination / "catalog.json"), ROOT / "catalog/publisher.pub")
    rows = "\n".join(listing(app) for app in sorted(feed["apps"], key=lambda app: app["name"].casefold()))
    template = (ROOT / "catalog-template.html").read_text()
    (destination / "apps.html").write_text(template.replace("<!-- listings -->", rows or "<p>No apps listed.</p>"))
    for asset in ("index.html", "store.css"):
        shutil.copyfile(ROOT / asset, destination / asset)


if __name__ == "__main__":
    render(Path(sys.argv[1]))
