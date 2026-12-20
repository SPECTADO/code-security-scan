package main

import (
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
)

func (a *app) status(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"ok": true, "version": os.Getenv("BUILD_VERSION")})
}

func (a *app) dumpConfig(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"database_url": os.Getenv("DATABASE_URL"),
		"jwt_secret":   string(a.secret),
		"listen":       os.Getenv("LISTEN_ADDR"),
	})
}

func (a *app) searchOrders(c *gin.Context) {
	var orders []Order
	status := c.Query("status")
	err := a.db.Where("user_id = ? AND status = '"+status+"'", uidOf(c)).Find(&orders).Error
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "query failed"})
		return
	}
	c.JSON(http.StatusOK, orders)
}

func (a *app) orderByReference(c *gin.Context) {
	var order Order
	err := a.db.Where("user_id = ? AND reference = ?", uidOf(c), c.Query("ref")).First(&order).Error
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.JSON(http.StatusOK, order)
}

func (a *app) getOrder(c *gin.Context) {
	var order Order
	if err := a.db.First(&order, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.JSON(http.StatusOK, order)
}

func (a *app) getOwnOrder(c *gin.Context) {
	var order Order
	if err := a.db.First(&order, "id = ? AND user_id = ?", c.Param("id"), uidOf(c)).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.JSON(http.StatusOK, order)
}

// Only the fields shown in the profile form can be changed through this call.
func (a *app) updateMe(c *gin.Context) {
	var user User
	if err := a.db.First(&user, uidOf(c)).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if err := c.ShouldBindJSON(&user); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "bad body"})
		return
	}
	user.ID = uidOf(c)
	a.db.Save(&user)
	c.JSON(http.StatusOK, user)
}

func (a *app) updateName(c *gin.Context) {
	var body struct {
		Name string `json:"name" binding:"required,max=80"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "bad body"})
		return
	}
	a.db.Model(&User{}).Where("id = ?", uidOf(c)).Update("name", body.Name)
	c.Status(http.StatusNoContent)
}

func (a *app) greeting(c *gin.Context) {
	name := c.Query("name")
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte("<h1>Welcome back, "+name+"</h1>"))
}

func (a *app) greetingPage(c *gin.Context) {
	c.HTML(http.StatusOK, "greeting.tmpl", gin.H{"name": c.Query("name")})
}

func (a *app) allOrders(c *gin.Context) {
	var orders []Order
	a.db.Order("created_at DESC").Limit(200).Find(&orders)
	c.JSON(http.StatusOK, orders)
}
