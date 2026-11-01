package store

import "sync"

type OrderStore struct {
	mu     sync.RWMutex
	orders map[string]map[string]interface{}
}

func NewOrderStore() *OrderStore {
	return &OrderStore{orders: make(map[string]map[string]interface{})}
}

func (s *OrderStore) FindByID(id string) map[string]interface{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.orders[id]
}
