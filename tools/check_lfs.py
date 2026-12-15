"""Check large binary assets in the Git index, including partially staged files."""

import codecs
import os
import re
import shlex
import subprocess
import sys

CUTOFF = 500_000
POINTER_HEADER = b"version https://git-lfs.github.com/spec/v1\n"


def is_binary(oid):
    decoder = codecs.getincrementaldecoder("utf-8")()
    with subprocess.Popen(["git", "cat-file", "blob", oid], stdout=subprocess.PIPE) as blob:
        first = True
        for chunk in iter(lambda: blob.stdout.read(65536), b""):
            # Raw Netpbm rasters can consist entirely of printable pixel values.
            if first and (chunk.startswith(b"%PDF-") or re.match(rb"P[456]\s", chunk)):
                break
            first = False
            if re.search(rb"[\x00-\x08\x0e-\x1b\x7f]", chunk):
                break
            try:
                decoder.decode(chunk)
            except UnicodeDecodeError:
                break
        else:
            if blob.wait():
                raise RuntimeError("Cannot read staged asset")
            try:
                decoder.decode(b"", final=True)
            except UnicodeDecodeError:
                return True
            return False
        blob.stdout.close()
        return True


def main():
    rows = subprocess.check_output([
        "git", "ls-files", "-z", "--format=%(objectmode) %(objectsize) %(objectname)%x09%(path)"
    ])
    entries = [row.split(b"\t", 1) for row in rows.split(b"\0") if row]
    attributes = subprocess.check_output(
        ["git", "check-attr", "--cached", "-z", "--stdin", "filter", "diff", "text"],
        input=b"".join(path + b"\0" for _, path in entries),
    ).split(b"\0")
    by_path = {}
    for path, attr, value in zip(attributes[::3], attributes[1::3], attributes[2::3]):
        by_path.setdefault(path, {})[attr] = value

    ok = True
    for metadata, path in entries:
        mode, size, oid = metadata.split()
        if mode not in (b"100644", b"100755") or int(size) == 0:
            continue
        attrs = by_path[path]
        tracked = attrs[b"filter"] == b"lfs"
        if int(size) < 1024:
            content = subprocess.check_output(["git", "cat-file", "blob", oid])
            if not tracked and not content.startswith(POINTER_HEADER):
                continue
            valid = subprocess.run(
                ["git", "lfs", "pointer", "--check", "--strict", "--stdin"], input=content
            )
            if valid.returncode:
                reason = "invalid Git LFS pointer"
            elif not tracked and int(re.search(rb"^size ([0-9]+)$", content, re.MULTILINE)[1]) >= CUTOFF:
                reason = "LFS pointer has no staged LFS tracking rule"
            else:
                continue
        elif tracked:
            reason = "LFS-tracked file stored as a regular Git blob"
        elif int(size) >= CUTOFF and (
            attrs[b"diff"] == b"unset" or attrs[b"text"] == b"unset" or is_binary(oid)
        ):
            reason = "stored as a regular Git blob"
        else:
            continue
        name = shlex.quote(os.fsdecode(path))
        if reason == "invalid Git LFS pointer":
            print(f"{name}: {reason}. Restore the original asset and stage it through Git LFS.",
                  file=sys.stderr)
        else:
            print(f"{name}: {reason}. Run git lfs track --filename -- {name}, "
                  f"then git add -- .gitattributes {name}.", file=sys.stderr)
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
