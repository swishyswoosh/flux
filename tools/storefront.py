"""Render the public storefront from the signed feed being deployed."""
from html import escape
from pathlib import Path
import json
import re
import shutil
import sys
import textwrap

import mistune

from release_listing import collect
from releases import listing_text
from catalog_format import RELEASE_URL, read_bounded, verified

render_markdown = mistune.create_markdown(escape=True)

ROOT = Path(__file__).resolve().parents[1]



def detail(app, destination, template, load):
    directory = destination / "apps" / app["id"]
    directory.mkdir(parents=True, exist_ok=True)
    listing = listing_text(ROOT / "catalog/entries" / (app["id"] + ".md"))
    info = load(app, directory, listing_screenshots=listing.screenshots)
    heading = escape(info["title"])
    version = escape(app["versionName"])
    content = ['<section class="product-heading">',
               f'<img class="product-icon" src="../../icons/{app["sha256"]}.png" alt="">',
               f'<h1>{heading}</h1></section>',
               '<div class="product-details"><div class="product-release">',
               f'<p class="product-category">{escape(app["category"])}</p>',
               f'<p class="product-summary">{escape(info["summary"])}</p>',
               f'<div class="product-action"><a class="download" href="{escape(app["url"])}">Download APK</a>'
               f'<span>v{version} · {info["size"] / (1024 * 1024):.1f} MiB</span></div>']
    if info["description"]:
        content.extend(f'<p>{escape(part)}</p>' for part in info["description"].split("\n\n"))
    screenshots = listing.screenshots or [
        (f"{info['title']} screenshot {number}", path)
        for number, path in enumerate(info["screenshots"], 1)
    ]
    if screenshots:
        content.append(
            '<div class="gallery-heading"><h2 id="gallery-title">Screenshots</h2>'
            '<div class="gallery-controls" hidden>'
            '<button type="button" aria-label="Previous screenshot" aria-controls="screenshots">←</button>'
            '<button type="button" aria-label="Next screenshot" aria-controls="screenshots">→</button>'
            '</div></div><div class="product-gallery" id="screenshots" role="region" aria-labelledby="gallery-title">'
        )
        for alt, url in screenshots:
            path = escape(url)
            content.append(f'<a href="{path}"><img src="{path}" alt="{escape(alt)}" referrerpolicy="no-referrer"></a>')
        content.append('</div>')
    content.append(f'<h2>Release notes</h2><p class="release-date">Version {version} · {escape(info["date"])}</p>')
    if info["notes"]:
        content.append('<div class="release-body">' + render_markdown(info["notes"]) + '</div>')
    permission_file = destination / (app["id"] + ".permissions.json")
    permissions = json.loads(permission_file.read_text())
    content.append('<details><summary>Requested permissions</summary>')
    if permissions:
        content.append('<ul>' + ''.join(f'<li>{escape(name)}</li>' for name in permissions) + '</ul>')
    else:
        content.append('<p>No permissions requested.</p>')
    content.extend(['</details></div><aside class="product-project">', '<h2>Project</h2>',
                    f'<p>Published by {escape(info["publisher"])}</p>'])
    links = [(info["project"], "Repository"), (info["source"], "Release source"), (info["release"], "GitHub release")]
    public_key = directory / "developer-key.pem"
    if app.get("developerKey"):
        body = "\n".join(textwrap.wrap(app["developerKey"], width=64))
        public_key.write_text(f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n", encoding="ascii")
        links.append((public_key.name, "Developer public key"))
    else:
        public_key.unlink(missing_ok=True)
    if info["license"]:
        links.append((info["license"], "License"))
    content.append('<div class="links">' + ' '.join(f'<a href="{escape(url)}">{label}</a>' for url, label in links)
                   + '</div></aside></div>')
    (directory / "index.html").write_text(template.replace("<!-- app title -->", heading)
                                          .replace("<!-- details -->", "\n".join(content)))
    permission_file.unlink()


def listing(app, destination):
    owner, repo, tag, _ = RELEASE_URL.fullmatch(app["url"]).groups()
    release = f"https://github.com/{owner}/{repo}/releases/tag/{tag}"
    icon_path = Path("icons") / (app["sha256"] + ".png")
    if not (destination / icon_path).is_file():
        raise ValueError(f"Missing published launcher icon for {app['id']}")
    icon = f'<img src="./{icon_path.as_posix()}" alt="" width="64" height="64">'
    return f"""<article data-keywords="{escape(app.get('keywords', ''))}">
<div class="app-heading"><a href="./apps/{app["id"]}/" aria-label="{escape(app["name"])}">{icon}</a><div><h3><a href="./apps/{app["id"]}/">{escape(app["name"])}</a></h3>
<small>Version {escape(app["versionName"])}</small></div></div>
<p>{escape(app["summary"])}</p>
<div class="links"><a href="{escape(release)}">Release notes</a>
<a href="{escape(app["url"])}">Download APK</a></div>
</article>"""


def render(destination, load=collect):
    feed = verified(read_bounded(destination / "catalog-listings.json"), ROOT / "catalog/publisher.pub", schema=3)
    groups = {}
    for app in sorted(feed["apps"], key=lambda app: app["name"].casefold()):
        detail(app, destination, (ROOT / "app-template.html").read_text(), load)
        category = app["category"]
        groups.setdefault(category, []).append(listing(app, destination))
    sections = []
    links = []
    template = (ROOT / "catalog-template.html").read_text()
    anchors = set(re.findall(r'\bid="([^"]+)"', template))
    next_anchor = 0
    for category, listings in sorted(groups.items()):
        anchor = category.lower().replace(" ", "-")
        if not re.fullmatch("[a-z]+(?:-[a-z]+)*", anchor) or anchor in anchors:
            while f"category-{next_anchor}" in anchors:
                next_anchor += 1
            anchor = f"category-{next_anchor}"
            next_anchor += 1
        anchors.add(anchor)
        links.append(f'<a href="#{anchor}">{escape(category)}</a>')
        sections.append(f'<section class="category" aria-labelledby="{anchor}">'
                        f'<h2 id="{anchor}">{escape(category)}</h2>' + "\n".join(listings) + '</section>')
    rows = ('<nav class="category-links" aria-label="Catalog sections">' + " ".join(links)
            + '</nav>' + "\n".join(sections)) if groups else ""
    (destination / "apps.html").write_text(template.replace("<!-- listings -->", rows or "<p>No apps listed.</p>"))
    shutil.copytree(ROOT / "fonts", destination / "fonts", dirs_exist_ok=True)
    for asset in ("index.html", "docs.html", "about.html", "store.css", "field.webp", "search.js", "gallery.js", "download-qr.png"):
        shutil.copyfile(ROOT / asset, destination / asset)


if __name__ == "__main__":
    render(Path(sys.argv[1]))
