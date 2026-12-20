package main

import (
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

type handler struct{}

func (h *handler) show(c echo.Context) error {
	return c.Redirect(302, c.QueryParam("next"))
}

func main() {
	e := echo.New()
	h := &handler{}
	e.Use(middleware.CSRF())
	admin := e.Group("/admin")
	admin.GET("/items/:id", h.show, middleware.KeyAuth(nil))
	e.Logger.Fatal(e.Start(":1323"))
}
