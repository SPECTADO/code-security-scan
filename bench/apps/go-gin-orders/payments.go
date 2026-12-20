package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
)

func (a *app) capturePayment(c *gin.Context) {
	var body struct {
		OrderID uint  `json:"order_id"`
		Amount  int64 `json:"amount"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "bad body"})
		return
	}
	payload, _ := json.Marshal(body)
	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	resp, err := client.Post(os.Getenv("PAYMENT_GATEWAY_URL")+"/capture", "application/json", bytes.NewReader(payload))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "gateway unreachable"})
		return
	}
	defer resp.Body.Close()
	c.Status(resp.StatusCode)
}

func captureViaPinnedClient(url string, payload []byte) (*http.Response, error) {
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
	return client.Post(url, "application/json", bytes.NewReader(payload))
}
