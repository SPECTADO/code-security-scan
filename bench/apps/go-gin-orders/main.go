package main

import (
	"log"
	"os"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type app struct {
	db     *gorm.DB
	secret []byte
}

func main() {
	db, err := gorm.Open(postgres.Open(os.Getenv("DATABASE_URL")), &gorm.Config{})
	if err != nil {
		log.Fatal(err)
	}
	a := &app{db: db, secret: []byte(os.Getenv("JWT_SECRET"))}

	r := gin.New()
	r.Use(gin.Recovery())
	r.GET("/status", a.status)
	r.GET("/debug/config", a.dumpConfig)

	api := r.Group("/api", a.requireUser)
	api.GET("/orders", a.searchOrders)
	api.GET("/orders/by-ref", a.orderByReference)
	api.GET("/orders/:id", a.getOrder)
	api.GET("/my/orders/:id", a.getOwnOrder)
	api.PUT("/me", a.updateMe)
	api.PUT("/me/name", a.updateName)
	api.POST("/uploads", a.uploadAttachment)
	api.POST("/uploads/avatar", a.uploadAvatar)
	api.POST("/coupons/redeem", a.redeemCoupon)
	api.POST("/coupons/checkout", a.redeemCouponAtCheckout)
	api.POST("/coupons/issue", a.issueCoupon)
	api.POST("/coupons/issue-gift", a.issueGiftCoupon)
	api.POST("/payments/capture", a.capturePayment)
	api.GET("/admin/orders", a.requireStaff, a.allOrders)
	api.GET("/greeting", a.greeting)
	api.GET("/greeting/page", a.greetingPage)

	log.Fatal(r.Run(os.Getenv("LISTEN_ADDR")))
}
