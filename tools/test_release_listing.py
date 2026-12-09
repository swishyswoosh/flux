import json
from pathlib import Path
import tempfile
import unittest

from release_listing import collect


class ReleaseListingTests(unittest.TestCase):
    def test_only_metadata_from_the_selected_tag_and_version_is_published(self):
        for version in (1, 2):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as folder:
                tag = f"v{version}"
                commit = str(version) * 40
                base = "fastlane/metadata/android/en-US/"
                apk = f"https://github.com/example/calendar/releases/download/{tag}/calendar.apk"
                entry = dict(id="example.calendar", url=apk, sha256="a"*64, versionCode=version,
                             name="Calendar", summary="A calendar")
                description, picture = (("docs/description.txt", "docs/screenshots/calendar.png") if version == 2
                                        else (base+"full_description.txt", base+"images/phoneScreenshots/1.png"))
                files = {description: f"Description {tag}".encode(),
                         picture: b"\x89PNG\r\n\x1a\n"+tag.encode()}
                files[base + f"changelogs/{version}.txt"] = b"Old notes"
                def read(url, limit):
                    if url.endswith("/releases/tags/"+tag):
                        return json.dumps(dict(tag_name=tag, draft=False, prerelease=False,
                                               published_at="2026-12-08", body=f"Changes {tag}" if version == 2 else "",
                                               assets=[dict(name="calendar.apk", size=4096, browser_download_url=apk,
                                                            digest="sha256:"+entry["sha256"])] )).encode()
                    if url.endswith("/commits/"+tag):
                        return json.dumps({"sha":commit}).encode()
                    if url.endswith(f"/git/trees/{commit}?recursive=1"):
                        return json.dumps({"truncated":False, "tree":[dict(mode="100644", path=p) for p in files]}).encode()
                    prefix = f"https://raw.githubusercontent.com/example/calendar/{commit}/"
                    self.assertTrue(url.startswith(prefix))
                    self.assertNotIn(base, url)
                    return files[url[len(prefix):]]
                directory = Path(folder)
                info = collect(entry, directory, read)
                self.assertEqual(info["description"], "Description "+tag if version == 2 else "")
                self.assertEqual(info["notes"], "Changes "+tag if version == 2 else "")
                self.assertEqual(info["summary"], entry["summary"])
                if version == 1:
                    self.assertEqual(info["screenshots"], [])
                    continue
                screenshot, = info["screenshots"]
                self.assertTrue((directory/screenshot).read_bytes().endswith(tag.encode()))
