# Add an app to Flux

Open a pull request from your fork with one file, `catalog/entries/<android-package-id>.md`. Include your app name, summary, category, and a direct link to the signed APK on a stable GitHub Release. Keywords and screenshot links are optional.

```markdown
# Observatory

Plan observing sessions and keep a log of what you see.

![Observing log](https://example.org/screenshots/log.png)

APK: https://github.com/example/observatory/releases/download/v1.0.0/observatory.apk
Category: Astronomy
Keywords: telescope, night sky
```

A Flux maintainer reviews your submission. If they merge it, Flux verifies the APK and publishes the listing with its launcher icon. Flux checks enrolled repositories daily for new stable releases. For updates, publish the signed APK with the same signing key and release naming pattern. Flux handles discovery and verification.

To add or update screenshots, edit the image links in the same Markdown file. Use direct HTTPS image URLs, one per line, in display order. Merging the edit updates the storefront on its next successful publication.

## Remove an app

Delete the app’s Markdown file in your fork and open a pull request. Once a maintainer merges it and publication succeeds, the listing, app page, screenshots, and generated icon disappear from the storefront. Flux drops the listing on its next successful refresh. Existing installations stay on the device.
