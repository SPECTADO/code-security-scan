package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func authRequired() gin.HandlerFunc {
	return func(c *gin.Context) { c.Next() }
}

func listUsers(c *gin.Context) {
	c.JSON(http.StatusOK, loadUsers(c.Query("q")))
}

func loadUsers(q string) []string { return []string{q} }

func main() {
	r := gin.Default()
	r.GET("/ping", func(c *gin.Context) { c.String(http.StatusOK, "pong") })
	api := r.Group("/api")
	api.Use(authRequired())
	v1 := api.Group("/v1")
	v1.GET("/users", listUsers)
	v1.POST("/files", func(c *gin.Context) {
		f, _ := c.FormFile("f")
		c.SaveUploadedFile(f, "/uploads/"+f.Filename)
	})
	r.Run()
}
