import io.grpc.Grpc;
import io.grpc.ManagedChannel;
import io.grpc.TlsChannelCredentials;

public class PaymentsClient {
    public ManagedChannel connect(String target) {
        return Grpc.newChannelBuilder(target, TlsChannelCredentials.create())
                .build();
    }
}
