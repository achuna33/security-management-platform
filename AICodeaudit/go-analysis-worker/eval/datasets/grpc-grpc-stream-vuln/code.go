package handler

// 生成样本 go-generate-datasets@v1|grpc/grpc-stream-vuln|vulnerable

import (
	"database/sql"

	pb "example.com/gen"
)

var db *sql.DB

type ChatServer struct {
	pb.UnimplementedChatServer
}

func (s *ChatServer) Chat(stream pb.Chat_ChatServer) error {
	in, err := stream.Recv()
	if err != nil {
		return err
	}
	db.Query("SELECT * FROM msgs WHERE body='" + in.Body + "'")
	return nil
}
