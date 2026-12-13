import java.io.File;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;

/** Sign the feed payload on stdin with the same keystore entry used for Flux APKs. */
class SignFeed {
    public static void main(String[] args) throws Exception {
        char[] password = System.getenv("PATCH_STORE_PASSWORD").toCharArray();
        KeyStore store = KeyStore.getInstance(new File(args[0]), password);
        var signer = Signature.getInstance("SHA256withRSA");
        signer.initSign((PrivateKey) store.getKey(System.getenv("PATCH_ALIAS"), password));
        signer.update(System.in.readAllBytes());
        System.out.write(signer.sign());
        System.out.flush();
    }
}
