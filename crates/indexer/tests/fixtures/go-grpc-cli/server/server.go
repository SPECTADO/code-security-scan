package server

import (
	"context"
	"net"

	"google.golang.org/grpc"

	pb "example.com/svc/proto"
)

type greeter struct {
	pb.UnimplementedGreeterServer
}

func (g *greeter) SayHello(ctx context.Context, req *pb.HelloRequest) (*pb.HelloReply, error) {
	return &pb.HelloReply{Message: greeting(req.GetName())}, nil
}

func (g *greeter) helper() {}

func greeting(name string) string { return "hello " + name }

func Serve(lis net.Listener) error {
	s := grpc.NewServer()
	pb.RegisterGreeterServer(s, &greeter{})
	return s.Serve(lis)
}
