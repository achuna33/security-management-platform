package handler

// 生成样本 go-generate-datasets@v1|grpc/grpc-safe-param|safe

import (
	"context"
	"database/sql"

	pb "example.com/gen"
)

var db *sql.DB

type ItemServer struct {
	pb.UnimplementedItemServer
}

func (s *ItemServer) GetItem(ctx context.Context, req *pb.GetItemRequest) (*pb.ItemReply, error) {
	db.Query("SELECT * FROM items WHERE id=?", req.ItemId)
	return &pb.ItemReply{}, nil
}
