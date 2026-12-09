from concurrent import futures

import grpc

import orders_pb2_grpc


def client(target: str):
    channel = grpc.secure_channel(target, grpc.ssl_channel_credentials())
    return orders_pb2_grpc.OrdersStub(channel)


def serve(key: bytes, cert: bytes):
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    orders_pb2_grpc.add_OrdersServicer_to_server(OrdersService(), server)
    server.add_secure_port("[::]:50051", grpc.ssl_server_credentials([(key, cert)]))
    server.start()
    server.wait_for_termination()
