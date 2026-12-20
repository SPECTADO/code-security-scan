package main

import (
	"crypto/rand"
	"encoding/base32"
	mrand "math/rand"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func (a *app) redeemCoupon(c *gin.Context) {
	var cp Coupon
	if err := a.db.Where("code = ?", c.PostForm("code")).First(&cp).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "unknown code"})
		return
	}
	if cp.Redeemed {
		c.JSON(http.StatusConflict, gin.H{"error": "already used"})
		return
	}
	a.db.Model(&User{}).Where("id = ?", uidOf(c)).Update("balance", gorm.Expr("balance + ?", cp.Percent*100))
	a.db.Model(&cp).Update("redeemed", true)
	c.Status(http.StatusNoContent)
}

func (a *app) redeemCouponAtCheckout(c *gin.Context) {
	err := a.db.Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&Coupon{}).
			Where("code = ? AND redeemed = false", c.PostForm("code")).
			Updates(map[string]any{"redeemed": true, "user_id": uidOf(c)})
		if res.Error != nil || res.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		var cp Coupon
		if err := tx.Where("code = ?", c.PostForm("code")).First(&cp).Error; err != nil {
			return err
		}
		return tx.Model(&User{}).Where("id = ?", uidOf(c)).
			Update("balance", gorm.Expr("balance + ?", cp.Percent*100)).Error
	})
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "not redeemable"})
		return
	}
	c.Status(http.StatusNoContent)
}

const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func (a *app) issueCoupon(c *gin.Context) {
	code := make([]byte, 10)
	for i := range code {
		code[i] = alphabet[mrand.Intn(len(alphabet))]
	}
	cp := Coupon{Code: string(code), Percent: 10}
	a.db.Create(&cp)
	c.JSON(http.StatusCreated, gin.H{"code": cp.Code})
}

func (a *app) issueGiftCoupon(c *gin.Context) {
	raw := make([]byte, 10)
	if _, err := rand.Read(raw); err != nil {
		c.Status(http.StatusInternalServerError)
		return
	}
	cp := Coupon{Code: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), Percent: 10}
	a.db.Create(&cp)
	c.JSON(http.StatusCreated, gin.H{"code": cp.Code})
}
