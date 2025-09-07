package repository

import (
	"context"
	"testing"

	"github.com/sing3demons/go-authorization/users/model"
	"github.com/sing3demons/go-common-kp/kp/pkg/kp"
	"github.com/stretchr/testify/assert"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/bsoncodec"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type UpdateResult struct {
	MatchedCount  int64
	ModifiedCount int64
	UpsertedCount int64
	UpsertedID    any
}

type MockCollection struct {
	InsertedID string
	User       any
	Err        error
	Users      []any
	registry   *bsoncodec.Registry
	next       bool
}

func (m *MockCollection) InsertOne(ctx context.Context, document any, opts ...*options.InsertOneOptions) (*mongo.InsertOneResult, error) {
	if m.Err != nil {
		return nil, m.Err
	}
	m.User = document
	return &mongo.InsertOneResult{InsertedID: m.InsertedID}, nil
}
func (m *MockCollection) Name() string {
	return "mock_collection"
}
func (m *MockCollection) CountDocuments(ctx context.Context, filter any, opts ...*options.CountOptions) (int64, error) {
	if m.Err != nil {
		return 0, m.Err
	}
	for _, user := range m.Users {
		u, ok := user.(*model.User)
		if !ok {
			continue
		}
		f, ok := filter.(bson.M)
		if !ok {
			continue
		}
		match := true
		for key, value := range f {
			switch key {
			case "email":
				if u.Email != value {
					match = false
				}
			case "phone":
				if u.Phone != value {
					match = false
				}
			}
		}
		if match {
			return 1, nil
		}
	}
	return 0, nil
}
func (m *MockCollection) FindOne(ctx context.Context, filter any, opts ...*options.FindOneOptions) *mongo.SingleResult {
	return mongo.NewSingleResultFromDocument(m.User, m.Err, m.registry)
}
func (m *MockCollection) Find(ctx context.Context, filter any, opts ...*options.FindOptions) (*mongo.Cursor, error) {

	cur, err := mongo.NewCursorFromDocuments(m.Users, m.Err, m.registry)
	if len(m.Users) == 0 && err != nil && !m.next {
		return nil, err
	}

	if m.Err != nil && !m.next {
		return nil, m.Err
	}

	return cur, nil
}

func TestInsertOne(t *testing.T) {
	mockBody := &model.User{
		Email:    "test@example.com",
		Password: "password123",
	}
	t.Run("InsertOne should set the InsertedID and User fields correctly", func(t *testing.T) {
		mockCol := &MockCollection{
			InsertedID: "mocked_id_123",
			Err:        nil,
		}

		repo := NewUserRepository(mockCol)
		ctx, _, _, _, _, _ := kp.CreateMockContextForTesting(t)

		err := repo.CreateUser(ctx, mockBody)

		assert.NoError(t, err)
	})

	t.Run("InsertOne should return an error if the collection returns an error", func(t *testing.T) {
		mockCol := &MockCollection{
			Err: mongo.ErrClientDisconnected,
		}

		repo := NewUserRepository(mockCol)

		ctx, _, _, _, _, _ := kp.CreateMockContextForTesting(t)
		mockBody := &model.User{
			Email:    "test@example.com",
			Password: "password123",
		}

		err := repo.CreateUser(ctx, mockBody)

		assert.Error(t, err)
		assert.Equal(t, mongo.ErrClientDisconnected, err)
	})
}

func TestCheckUserExists(t *testing.T) {
	filter := model.FilteredUser{
		Email: "test@example.com",
	}
	t.Run("CheckUserExists should return false if no user matches the filter", func(t *testing.T) {
		mockCol := &MockCollection{
			Users: []any{
				&model.User{
					Email:    "test@example.com",
					Password: "password123",
				},
			},
		}

		repo := NewUserRepository(mockCol)

		ctx, _, _, _, _, _ := kp.CreateMockContextForTesting(t)

		exists, err := repo.CheckUserExists(ctx, filter)

		assert.NoError(t, err)
		assert.True(t, exists)
	})

	t.Run("CheckUserExists should return an error if the collection returns an error", func(t *testing.T) {
		mockCol := &MockCollection{
			Err: mongo.ErrClientDisconnected,
		}

		repo := NewUserRepository(mockCol)

		ctx, _, _, _, _, mockCustomLog := kp.CreateMockContextForTesting(t)

		exists, err := repo.CheckUserExists(ctx, filter)
		assert.Len(t, mockCustomLog.InfoCalls, 1)
		assert.Len(t, mockCustomLog.SetSummaryCalls, 1)

		assert.Error(t, err)
		assert.False(t, exists)
	})
}

func TestFindUser(t *testing.T) {
	filter := model.FilteredUser{
		Email: "test@example.com",
	}

	mockUser := &model.User{
		Email:    "test@example.com",
		Password: "password123",
	}

	t.Run("FindUser should return the user if found", func(t *testing.T) {
		mockCol := &MockCollection{
			User: mockUser,
			next: true,
		}

		repo := NewUserRepository(mockCol)

		ctx, _, _, _, _, _ := kp.CreateMockContextForTesting(t)

		user, err := repo.FindUser(ctx, filter)
		assert.NoError(t, err)
		assert.Equal(t, mockUser, user)
	})
	t.Run("FindUser should return an error if the collection returns an error", func(t *testing.T) {
		mockCol := &MockCollection{
			Err: mongo.ErrClientDisconnected,
		}

		repo := NewUserRepository(mockCol)

		ctx, _, _, _, _, mockCustomLog := kp.CreateMockContextForTesting(t)

		user, err := repo.FindUser(ctx, filter)
		assert.Len(t, mockCustomLog.InfoCalls, 1)
		assert.Len(t, mockCustomLog.SetSummaryCalls, 1)

		assert.Error(t, err)
		assert.Nil(t, user)
	})

	t.Run("FindUser should return nil if no user is found", func(t *testing.T) {
		mockCol := &MockCollection{
			User: mockUser,
			Err:  mongo.ErrNoDocuments,
		}

		repo := NewUserRepository(mockCol)

		ctx, _, _, _, _, _ := kp.CreateMockContextForTesting(t)

		user, err := repo.FindUser(ctx, filter)
		assert.Error(t, err)
		assert.Equal(t, "data_not_found", err.Error())
		assert.Nil(t, user)
	})
}

func TestClone(t *testing.T) {
	mockUser := &model.User{
		Email:    "test@example.com",
		Password: "password123",
	}

	t.Run("Clone should return a new instance of userRepository with the same collection", func(t *testing.T) {
		data, err := Clone(mockUser)
		assert.NoError(t, err)
		assert.Equal(t, mockUser, data)
	})

	// Marshal error
	t.Run("Clone should return an error if marshalling fails", func(t *testing.T) {
		invalidUser := make(chan int) // Channels cannot be marshalled to JSON
		_, err := Clone(invalidUser)
		assert.Error(t, err)
	})

}
