"""Keep the authenticated upgrade to the first two-key Flux release available."""
import os
from pathlib import Path
from urllib.request import urlopen

import catalog_format as catalog
import releases


def existing(name, schema=1):
    with urlopen(f"https://swishyswoosh.github.io/flux/{name}", timeout=30) as response:
        raw = response.read(catalog.LIMIT + 1)
    if len(raw) > catalog.LIMIT:
        raise ValueError("legacy feed exceeds size limit")
    return catalog.verified(raw, releases.ROOT / "catalog/legacy.pub", schema=schema), raw


def bridge(directory):
    current, raw = existing("flux-update.json")
    releases.validate_self(current)
    if current["revision"] < 22:
        public = releases.ROOT / releases.PUBLIC_KEY
        candidate = catalog.verified(catalog.read_bounded(directory / "flux-update.json"), public)
        releases.validate_self(candidate)
        if candidate["revision"] != 22 or candidate["apps"][0]["versionName"] != "0.3.19":
            raise ValueError("publish Flux 0.3.19 build 22 before switching feed keys")
        releases.sign_payload(catalog.encode(candidate), releases.ROOT / "catalog/legacy.pub",
                              directory / "legacy-update.json", os.environ.pop("LEGACY_FEED_KEY"))
    elif current["revision"] == 22 and current["apps"][0]["versionName"] == "0.3.19":
        catalog.write_output(directory / "legacy-update.json", raw)
    else:
        raise ValueError("unexpected legacy update version")


def preserve_catalogs(directory):
    for name, schema in (("catalog.json", 1), ("catalog-search.json", 2), ("catalog-listings.json", 3)):
        _, raw = existing(name, schema)
        catalog.write_output(directory / name, raw)
        if schema == 1:
            catalog.write_output(directory / "feeds/ml-dsa-87/catalog.json", raw)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("bridge", "catalogs"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.operation == "bridge":
        bridge(args.directory)
    else:
        preserve_catalogs(args.directory)
