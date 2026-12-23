package orders

import "database/sql"

type OrderRepo struct {
	db *sql.DB
}

type CartRepo struct {
	db *sql.DB
}

func (r *OrderRepo) Find(id string) error {
	_, err := r.db.Query("select * from orders where id = " + id)
	return err
}

func (r *CartRepo) Find(id string) error {
	_, err := r.db.Query("select * from cart where id = ?", id)
	return err
}
