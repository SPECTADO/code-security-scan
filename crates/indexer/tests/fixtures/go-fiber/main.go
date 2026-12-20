package main

import (
	"os/exec"

	"github.com/gofiber/fiber/v2"
)

func run(c *fiber.Ctx) error {
	out, err := exec.Command(c.Query("bin")).Output()
	if err != nil {
		return err
	}
	return c.Send(out)
}

func main() {
	app := fiber.New()
	api := app.Group("/api")
	api.Get("/run", run)
	api.All("/any", func(c *fiber.Ctx) error { return nil })
	app.Listen(":3000")
}
