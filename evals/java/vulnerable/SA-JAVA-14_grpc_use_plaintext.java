import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;

public class PaymentsClient {
    public ManagedChannel connect(String target) {
        return ManagedChannelBuilder.forTarget(target)
                .usePlaintext()
                .build();
    }
}
