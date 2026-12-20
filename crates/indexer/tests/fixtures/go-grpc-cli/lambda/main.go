package main

import (
	"context"

	"github.com/aws/aws-lambda-go/lambda"
)

func handle(ctx context.Context, ev map[string]string) (string, error) {
	return ev["name"], nil
}

func main() {
	lambda.Start(handle)
}
