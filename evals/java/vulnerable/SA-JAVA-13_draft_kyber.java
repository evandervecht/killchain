import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec;

public class SessionKeys {
    public KeyPair generate() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Kyber", "BCPQC");
        kpg.initialize(KyberParameterSpec.kyber768, new SecureRandom());
        return kpg.generateKeyPair();
    }
}
