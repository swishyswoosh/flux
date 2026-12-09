"""Render the public storefront from the signed feed being deployed."""
from html import escape
from pathlib import Path
import shutil
import sys

from catalog_format import RELEASE_URL, read_bounded, verified

ROOT = Path(__file__).resolve().parents[1]
CATEGORIES = {"app.enduring": "Calendars", "app.droid.mech": "Robots"}


def listing(app):
    owner, repo, tag, _ = RELEASE_URL.fullmatch(app["url"]).groups()
    release = f"https://github.com/{owner}/{repo}/releases/tag/{tag}"
    icon_path = Path("icons") / (app["id"] + ".png")
    icon = (f'<img src="./{escape(icon_path.as_posix())}" alt="" width="64" height="64">'
            if (ROOT / icon_path).is_file() else "")
    return f"""<article data-keywords="{escape(app.get('keywords', ''))}">
<div class="app-heading">{icon}<div><h3>{escape(app["name"])}</h3>
<small>Version {escape(app["versionName"])}</small></div></div>
<p>{escape(app["summary"])}</p>
<div class="links"><a href="{escape(release)}">Release notes</a>
<a href="{escape(app["url"])}">Download APK</a></div>
</article>"""


def render(destination):
    feed = verified(read_bounded(destination / "catalog-search.json"), ROOT / "catalog/publisher.pub", schema=2)
    groups = {}
    for app in sorted(feed["apps"], key=lambda app: app["name"].casefold()):
        category = CATEGORIES.get(app["id"], "Other apps")
        groups.setdefault(category, []).append(listing(app))
    sections = []
    links = []
    for category, listings in sorted(groups.items()):
        anchor = category.lower().replace(" ", "-")
        links.append(f'<a href="#{anchor}">{escape(category)}</a>')
        sections.append(f'<section class="category" aria-labelledby="{anchor}">'
                        f'<h2 id="{anchor}">{escape(category)}</h2>' + "\n".join(listings) + '</section>')
    rows = ('<nav class="category-links" aria-label="Catalog sections">' + " ".join(links)
            + '</nav>' + "\n".join(sections)) if groups else ""
    template = (ROOT / "catalog-template.html").read_text()
    (destination / "apps.html").write_text(template.replace("<!-- listings -->", rows or "<p>No apps listed.</p>"))
    shutil.copytree(ROOT / "icons", destination / "icons", dirs_exist_ok=True)
    for asset in ("index.html", "docs.html", "about.html", "store.css", "field.webp", "search.js", "download-qr.png"):
        shutil.copyfile(ROOT / asset, destination / asset)


if __name__ == "__main__":
    render(Path(sys.argv[1]))
