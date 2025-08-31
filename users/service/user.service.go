package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sing3demons/go-authorization/users/model"
	"github.com/sing3demons/go-authorization/users/repository"
	"github.com/sing3demons/go-common-kp/kp/pkg/kp"
	"golang.org/x/crypto/bcrypt"
)

type UserService interface {
	CreateUser(ctx *kp.Context, user *model.User) error
	Login(ctx *kp.Context, body *model.User) (string, error)
	VerifyToken(ctx *kp.Context, token string) (map[string]any, error)
}

type AuthService interface {
	GenerateJWT(header, payload any, privateKeyPEM string) (string, error)
}

type userService struct {
	repo repository.UserRepository
	auth AuthService
}

func NewUserService(repo repository.UserRepository, auth AuthService) UserService {
	return &userService{repo, auth}
}

func (s *userService) CreateUser(ctx *kp.Context, user *model.User) error {
	user.Password = HashPassword(user.Password, bcrypt.DefaultCost)

	// Check if user with the same email or phone already exists
	exists, err := s.repo.CheckUserExists(ctx, model.FilteredUser{
		Email: user.Email,
		Phone: user.Phone,
	})
	if err != nil {
		return err
	}
	if exists {
		return errors.New("user_exists")
	}

	return s.repo.CreateUser(ctx, user)
}

func HashPassword(password string, cost int) string {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		panic(err)
	}
	hashedPwd := string(bytes)
	return hashedPwd
}

func checkPasswordHash(password, hash string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
}

func (s *userService) Login(ctx *kp.Context, body *model.User) (string, error) {
	user, err := s.repo.FindUser(ctx, model.FilteredUser{Email: body.Email, Phone: body.Phone})
	if err != nil {
		return "", err
	}

	if err := checkPasswordHash(body.Password, user.Password); err != nil {
		ctx.Log().AddField("Error", err.Error())
		return "", errors.New("invalid_credentials")
	}

	header := map[string]any{"alg": "RS256", "typ": "JWT"}
	payload := map[string]any{
		"sub":   user.ID,
		"email": user.Email,
		"exp":   time.Now().Add(time.Minute).Unix() + 5,
	}

	wd, err := os.Getwd() // current working dir
	if err != nil {
		return "", err
	}

	keyPath := filepath.Join(wd, "configs", "private.pem")
	privateKey, err := os.ReadFile(keyPath)
	if err != nil {
		ctx.Log().AddField("Error", err.Error())
		return "", errors.New("server_error")
	}

	token, err := s.auth.GenerateJWT(header, payload, string(privateKey))
	if err != nil {
		ctx.Log().AddField("Error", err.Error())
		return "", errors.New("server_error")
	}

	return token, nil
}

func (s *userService) VerifyToken(ctx *kp.Context, token string) (map[string]any, error) {
	wd, err := os.Getwd() // current working dir
	if err != nil {
		ctx.Log().AddField("Error", err.Error())
		return nil, err
	}
	keyPath := filepath.Join(wd, "configs", "public.pem")
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		ctx.Log().AddField("Error", err.Error())
		return nil, err
	}

	publicKey, err := jwt.ParseRSAPublicKeyFromPEM(keyData)
	if err != nil {
		ctx.Log().AddField("Error", err.Error())
		return nil, err
	}

	t, err := jwt.Parse(token, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return publicKey, nil
	})
	if err != nil {
		ctx.Log().AddField("Error", err.Error())

		return nil, err
	}

	return t.Claims.(jwt.MapClaims), nil
}
