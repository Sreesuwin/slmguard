import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

public class PaymentCrypto {
    void init() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        Cipher legacy = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        MessageDigest md = MessageDigest.getInstance("SHA-1");
    }
}
