import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;

public class SessionKeys {
    // JDK 24+ (JEP 496): FIPS 203 ML-KEM in the default provider
    public KeyPair generate() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM");
        kpg.initialize(NamedParameterSpec.ML_KEM_768);
        return kpg.generateKeyPair();
    }
}
