package service

import (
	"benchmark/go/orderdetail/store"
)

type OrderService struct {
	st *store.OrderStore
}

func NewOrderService(st *store.OrderStore) *OrderService {
	return &OrderService{st: st}
}

func (s *OrderService) GetOrderDetail(orderID string) map[string]interface{} {
	// 直接按订单号取——不校验是否属于当前用户
	return s.st.FindByID(orderID)
}
