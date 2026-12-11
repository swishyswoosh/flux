# Add an app to Flux

Open a pull request from your fork with one file, `catalog/entries/<android-package-id>.md`. Include your app name, summary, category, and a direct link to the signed APK on a stable GitHub Release. Keywords and screenshot links are optional.

```markdown
# Observatory

Plan observing sessions and keep a log of what you see.

![Observing log](https://example.org/screenshots/log.png)

APK: https://github.com/example/observatory/releases/download/v1.0.0/observatory.apk
Category: Astronomy
Keywords: telescope, night sky
Developer key: <base64 DER SubjectPublicKeyInfo for your ML-DSA-87 key>
```

A Flux maintainer reviews your submission. If they merge it, Flux verifies the APK and publishes the listing with its launcher icon. Flux checks enrolled repositories daily for new stable releases. For updates, publish the signed APK with the same signing key and release naming pattern. Flux handles discovery and verification.

To add or update screenshots, edit the image links in the same Markdown file. Use direct HTTPS image URLs, one per line, in display order. Merging the edit updates the storefront on its next successful publication.

## Sign your APK for Flux

Include your public key on the last line of the listing. Flux publishes it in the signed catalog and provides a PEM download under Project on the app’s page. A maintainer confirms its SHA-256 fingerprint with you through a separately authenticated channel before merging it or accepting a key change. A listing with a pending key can be browsed, but Flux blocks installation.

With OpenSSL 3.5 or newer, export the public value from your private signing key:

```sh
openssl pkey -in developer.pem -pubout -outform DER | openssl base64 -A
```

A password-protected PKCS#12 keystore can be used directly in both commands. Replace `developer.pem` with your `.p12` file and enter the password when OpenSSL prompts.

After Android signing is complete, sign the exact release APK with that same ML-DSA-87 key. Upload the binary signature to the same GitHub Release alongside the APK, using its complete filename followed by `.sig`.

```sh
openssl pkeyutl -sign -rawin -inkey developer.pem -in observatory.apk -out observatory.apk.sig
```

## Remove an app

Delete the app’s Markdown file in your fork and open a pull request. Once a maintainer merges it and publication succeeds, the listing, app page, screenshots, and generated icon disappear from the storefront. Flux drops the listing on its next successful refresh. Existing installations stay on the device.
