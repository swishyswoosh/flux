import com.android.apksig.DefaultApkSignerEngine;
import com.android.apksig.apk.ApkUtils;
import com.android.apksig.util.DataSources;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;

/** Produce a v2 signing block over the original ZIP entries, including existing META-INF files. */
class SigningPatch {
    public static void main(String[] args) throws Exception {
        Path original = Path.of(args[0]), result = Path.of(args[1]), block = Path.of(args[2]);
        char[] password = System.getenv("PATCH_STORE_PASSWORD").toCharArray();
        KeyStore store = KeyStore.getInstance(Path.of(args[3]).toFile(), password);
        String alias = args[4];
        var cert = (X509Certificate) store.getCertificate(alias);
        String fingerprint = java.util.HexFormat.of().formatHex(java.security.MessageDigest
                .getInstance("SHA-256").digest(cert.getEncoded()));
        if (!fingerprint.equals(args[5])) throw new IllegalArgumentException("Unexpected installation certificate");
        var signer = new DefaultApkSignerEngine.SignerConfig.Builder("publisher",
                new com.android.apksig.KeyConfig.Jca((PrivateKey) store.getKey(alias, password)), List.of(cert)).build();
        try (var input = new RandomAccessFile(original.toFile(), "r");
             var output = new RandomAccessFile(result.toFile(), "rw");
             var engine = new DefaultApkSignerEngine.Builder(List.of(signer), 26)
                     .setV1SigningEnabled(false).setV2SigningEnabled(true).setV3SigningEnabled(false).build()) {
            var apk = DataSources.asDataSource(input);
            var zip = ApkUtils.findZipSections(apk);
            long start = ApkUtils.findApkSigningBlock(apk, zip).getStartOffset();
            long cd = zip.getZipCentralDirectoryOffset(), end = zip.getZipEndOfCentralDirectoryOffset();
            if (end != cd + zip.getZipCentralDirectorySizeBytes()) throw new IllegalArgumentException("Noncontiguous ZIP directory");
            var prefix = apk.slice(0, start);
            var directory = apk.slice(cd, end - cd);
            ByteBuffer eocd = zip.getZipEndOfCentralDirectory().order(ByteOrder.LITTLE_ENDIAN);
            ApkUtils.setZipEocdCentralDirectoryOffset(eocd, start);
            var request = engine.outputZipSections2(prefix, directory, DataSources.asDataSource(eocd));
            if (request.getPaddingSizeBeforeApkSigningBlock() != 0) throw new IllegalArgumentException("Unaligned source signing block");
            byte[] replacement = request.getApkSigningBlock();
            Files.write(block, replacement);
            output.setLength(0);
            copy(input, output, 0, start);
            output.write(replacement);
            copy(input, output, cd, end - cd);
            ApkUtils.setZipEocdCentralDirectoryOffset(eocd, start + replacement.length);
            byte[] tail = new byte[eocd.remaining()];
            eocd.get(tail);
            output.write(tail);
            request.done();
            engine.outputDone();

        }
    }

    private static void copy(RandomAccessFile in, RandomAccessFile out, long offset, long count) throws Exception {
        in.seek(offset);
        byte[] buffer = new byte[65536];
        while (count > 0) {
            int size = (int) Math.min(buffer.length, count);
            in.readFully(buffer, 0, size);
            out.write(buffer, 0, size);
            count -= size;
        }
    }
}
