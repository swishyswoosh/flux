# Add an app to Flux

1. Publish your signed Android APK on a stable GitHub Release. The APK is the only file Flux needs.
2. From your fork, open a pull request with one file, `catalog/entries/<android-package-id>.md`. Include the app name, summary, APK URL and category. Keywords and screenshot links are optional.

```markdown
# Observatory

Plan observing sessions and keep a log of what you see.

![Observing log](https://example.org/screenshots/log.png)

APK: https://github.com/example/observatory/releases/download/v1.0.0/observatory.apk
Category: Astronomy
Keywords: telescope, night sky
```

Flux verifies the embedded Android signature and records the signing certificate and APK checksum in the signed catalog. For subsequent releases, keep the same signing certificate and APK naming pattern, increase the Android version code, and upload the new APK. Flux checks your repository daily.

## Remove an app

Delete the app’s Markdown file in your fork and open a pull request. Once a maintainer merges it and publication succeeds, the listing, app page, screenshots, and generated icon disappear from the storefront. Flux drops the listing on its next successful refresh. Existing installations stay on the device.
