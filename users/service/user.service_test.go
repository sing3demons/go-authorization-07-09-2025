package service_test

import (
	"errors"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sing3demons/go-authorization/users/model"
	"github.com/sing3demons/go-authorization/users/service"
	"github.com/sing3demons/go-common-kp/kp/pkg/kp"
	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/bcrypt"
)

// CreateUser(ctx *kp.Context, user *model.User) error
// CheckUserExists(ctx *kp.Context, filter model.FilteredUser) (bool, error)
// FindUser(ctx *kp.Context, filter model.FilteredUser) (*model.User, error)
type mockUserRepository struct {
	data *model.User
	err  error
}

func (m *mockUserRepository) CreateUser(ctx *kp.Context, user *model.User) error {
	return m.err
}

func (m *mockUserRepository) CheckUserExists(ctx *kp.Context, filter model.FilteredUser) (bool, error) {
	if m.data != nil {
		return true, m.err
	}
	return false, m.err
}

func (m *mockUserRepository) FindUser(ctx *kp.Context, filter model.FilteredUser) (*model.User, error) {
	return m.data, m.err
}

type MockAuth struct {
	err  error
	data string
}

func (a *MockAuth) GenerateJWT(header, payload any, privateKeyPEM string) (string, error) {
	if a.err != nil {
		return "", a.err
	}

	if a.data != "" {
		return a.data, nil
	}

	return "mocked.jwt.token", nil
}
func (a *MockAuth) VerifyJWT(tokenStr string, publicKeyPEM string) (*jwt.Token, error) {
	if a.err != nil {
		return nil, a.err
	}

	return &jwt.Token{}, nil
}

func TestCreateUser(t *testing.T) {
	mockAuth := MockAuth{}
	// ctx, _, recorder, mockKafka, mockAppLog, mockCustomLog := kp.CreateMockContextForTesting(t)
	ctx, _, _, _, _, _ := kp.CreateMockContextForTesting(t)
	mockBody := model.User{
		Email:    "test@example.com",
		Password: "password123",
	}
	t.Run("success", func(t *testing.T) {

		repo := mockUserRepository{}
		svc := service.NewUserService(&repo, &mockAuth)

		err := svc.CreateUser(ctx, &mockBody)

		assert.NoError(t, err)
	})

	t.Run("user_exists", func(t *testing.T) {
		repo := mockUserRepository{
			data: &model.User{
				ID:       "123",
				Email:    "test@example.com",
				Password: "password123",
			},
		}
		svc := service.NewUserService(&repo, &mockAuth)

		err := svc.CreateUser(ctx, &mockBody)

		assert.Error(t, err, "user_exists")
	})

	t.Run("repo_error", func(t *testing.T) {
		repo := mockUserRepository{
			err: errors.New("repository error"),
		}
		svc := service.NewUserService(&repo, &mockAuth)

		err := svc.CreateUser(ctx, &mockBody)

		assert.Error(t, err, "repository error")
	})

	t.Run("hash_password_panic", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Errorf("expected panic, but function did not panic")
			}
		}()

		// bcrypt.MaxCost+1 is invalid → will cause error → panic
		service.HashPassword("secret", bcrypt.MaxCost+1)
		assert.Panics(t, func() {
			service.HashPassword("secret", bcrypt.MaxCost+1)
		})
	})
}
