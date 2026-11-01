package handler

import (
	"github.com/gin-gonic/gin"
	"benchmark/go/orderdetail/service"
)

func RegisterOrderRoutes(r *gin.Engine, svc *service.OrderService) {
	r.GET("/orders/detail", func(c *gin.Context) {
		orderID := c.Query("orderId")
		result := svc.GetOrderDetail(orderID)
		c.JSON(200, result)
	})
}
