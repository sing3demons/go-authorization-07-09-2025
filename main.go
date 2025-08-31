package main

import (
	"context"
	"log"
	"os"

	"github.com/sing3demons/go-authorization/auth"
	"github.com/sing3demons/go-authorization/users/handler"
	"github.com/sing3demons/go-authorization/users/repository"
	userService "github.com/sing3demons/go-authorization/users/service"
	config "github.com/sing3demons/go-common-kp/kp/configs"
	"github.com/sing3demons/go-common-kp/kp/pkg/kp"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

func ConnectMongo(uri string) *mongo.Client {
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI(uri))
	if err != nil {
		log.Fatal(err)
	}
	return client
}

func main() {
	conf := config.NewConfig()
	if os.Getenv("ENV") == "docker" {
		conf.LoadEnv("configs/.docker.env")
	} else {
		conf.LoadEnv("configs")
	}

	client := ConnectMongo("mongodb://localhost:27017")

	db := client.Database("users")
	userCollection := db.Collection("users")

	app := kp.NewApplication(conf)

	app.Get("/healthz", healthCheckHandler)

	authService := auth.JWTAuth{}
	// user
	userRepository := repository.NewUserRepository(userCollection)
	userService := userService.NewUserService(userRepository, authService)
	userHandler := handler.NewUserHandler(userService)
	app.Post("/signup", userHandler.CreateUser)
	app.Post("/login", userHandler.Login)
	app.Post("/verify", userHandler.VerifyToken)
	app.Get("/verify", userHandler.VerifyToken)
	app.Start()
}

func healthCheckHandler(ctx *kp.Context) error {
	ctx.LogAuto()
	ctx.Info("Health check endpoint hit")
	return ctx.JSON(200, map[string]string{
		"status": "OK",
	})
}
