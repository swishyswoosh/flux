# Add an app to Flux

1. Publish your Android-signed APK and its detached developer signature together on a stable GitHub Release. For an APK named `observatory.apk`, upload `observatory.apk` and `observatory.apk.sig`. [Signing commands](#sign-each-release)
2. From your fork, open a pull request with one file, `catalog/entries/<android-package-id>.md`. Include the app name, summary, APK URL, category, and your public key. Keywords and screenshot links are optional.

```markdown
# Observatory

Plan observing sessions and keep a log of what you see.

![Observing log](https://example.org/screenshots/log.png)

APK: https://github.com/example/observatory/releases/download/v1.0.0/observatory.apk
Category: Astronomy
Keywords: telescope, night sky
Developer key: <base64 DER SubjectPublicKeyInfo for your developer signing key>
```

A maintainer confirms the public key’s SHA-256 fingerprint with you through a separately authenticated channel before accepting it. Once enrolled, Flux checks your repository daily. For subsequent releases, keep the APK naming pattern, increase the Android version code, and attach both files again. You only need another listing edit if the listing information or developer key changes.

## Enroll your public key

Flux 0.3.17 supports these detached APK signatures:

| Family | Accepted keys |
| --- | --- |
| ML-DSA | ML-DSA-44, ML-DSA-65, ML-DSA-87 |
| SLH-DSA | SHA2 or SHAKE, each with 128s, 128f, 192s, 192f, 256s, or 256f |

Use the pure signature algorithm over the complete APK with an empty context. For example, `SLH-DSA-SHA2-128s` is a supported key type. One public key in the listing identifies both the developer key and the algorithm. Flux 0.3.16 supports ML-DSA-87 only. ML-DSA verification streams the APK. SLH-DSA verification currently needs a contiguous memory buffer the size of the APK on the device, so large SLH-DSA-signed downloads can exceed the available memory.

Use OpenSSL 3.5 or later. The following commands use `developer.p12`, a keystore containing your developer signing key. You can also use a PEM private key. Keep the keystore and its password private.

Export the public key once. Paste the single line printed by the second command after `Developer key:` on the last line of your Markdown listing. The third command prints the fingerprint for the maintainer.

```sh
openssl pkey -in developer.p12 -pubout -outform DER -out developer-public.der
openssl base64 -A -in developer-public.der
openssl dgst -sha256 developer-public.der
```

## Sign each release

Sign the APK with your usual Android release key. Android supports APK signing algorithms including RSA and ECDSA. For updates, Flux checks that the Android signing certificate matches the one already enrolled.

Then sign the finished APK bytes to produce the separate `.apk.sig` file. Flux selects the algorithm from the enrolled public key. Verify it before uploading the pair.

```sh
openssl pkeyutl -sign -rawin -inkey developer.p12 -in observatory.apk -out observatory.apk.sig
openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey developer-public.der -in observatory.apk -sigfile observatory.apk.sig
```

Use the exact release filename in both commands, including any version number. Flux appends `.sig` to the APK download URL and checks the signature before manual installs and automatic updates. A missing or invalid signature blocks installation. Anyone can download the enrolled public key under **Project** on the app’s Flux page.

## Remove an app

Delete the app’s Markdown file in your fork and open a pull request. Once a maintainer merges it and publication succeeds, the listing, app page, screenshots, and generated icon disappear from the storefront. Flux drops the listing on its next successful refresh. Existing installations stay on the device.
