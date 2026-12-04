import copy
import unittest
import releases


class FluxReleaseTests(unittest.TestCase):
    def setUp(self):
        self.app = dict(id="app.flux", name="Flux", summary="Flux store update.",
                        versionName="0.2.0", versionCode=2, minSdk=26, sha256="0"*64,
                        signerSha256="dbb4c1a8851c313d93719bb9baf2c1dfbacdcac06f7ee6611b6cb9c06259376a",
                        url="https://github.com/swishyswoosh/flux/releases/download/v0.2.0/flux.apk")
        self.doc = dict(schema=1, revision=2, apps=[self.app])

    def test_only_flux_from_stable_versioned_release(self):
        releases.validate_self(self.doc)
        for key, value in [("id", "app.other"), ("versionName", "0.2.1"), ("versionName","0.2.0-rc1"),
                           ("signerSha256","1"*64), ("url",self.app["url"].replace("/flux/","/mech/"))]:
            doc = copy.deepcopy(self.doc)
            doc["apps"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                releases.validate_self(doc)

    def test_conflicting_revision(self):
        self.doc["revision"] = 3
        with self.assertRaises(ValueError):
            releases.validate_self(self.doc)
