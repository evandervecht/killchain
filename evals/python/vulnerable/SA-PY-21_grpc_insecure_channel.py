from concurrent import futures

import grpc

import orders_pb2_grpc


def client(target: str):
    channel = grpc.insecure_channel(target)
    return orders_pb2_grpc.OrdersStub(channel)


def serve():
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    orders_pb2_grpc.add_OrdersServicer_to_server(OrdersService(), server)
    server.add_insecure_port("[::]:50051")
    server.start()
    server.wait_for_termination()
