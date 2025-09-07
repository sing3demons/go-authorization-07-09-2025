package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sing3demons/go-authorization/users/model"
	"github.com/sing3demons/go-common-kp/kp/pkg/kp"
	"github.com/sing3demons/go-common-kp/kp/pkg/logger"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type UserRepository interface {
	CreateUser(ctx *kp.Context, user *model.User) error
	CheckUserExists(ctx *kp.Context, filter model.FilteredUser) (bool, error)
	FindUser(ctx *kp.Context, filter model.FilteredUser) (*model.User, error)
}

type ICollection interface {
	InsertOne(ctx context.Context, document any, opts ...*options.InsertOneOptions) (*mongo.InsertOneResult, error)
	Name() string
	CountDocuments(ctx context.Context, filter any, opts ...*options.CountOptions) (int64, error)
	FindOne(ctx context.Context, filter any, opts ...*options.FindOneOptions) *mongo.SingleResult
	Find(ctx context.Context, filter any, opts ...*options.FindOptions) (*mongo.Cursor, error)
}

type userRepository struct {
	col ICollection
}

func NewUserRepository(col ICollection) UserRepository {
	return &userRepository{col}
}

func Clone[T any](src T) (T, error) {
	var dst T
	data, err := json.Marshal(src)
	if err != nil {
		return dst, err
	}
	err = json.Unmarshal(data, &dst)
	return dst, err
}

func (r *userRepository) CreateUser(ctx *kp.Context, user *model.User) error {
	log := ctx.Log()

	startTime := time.Now()
	params := logger.LogEventTag{
		Node:        "mongo",
		Command:     "insert_user",
		Code:        "20000",
		Description: "success",
	}
	user.CreatedAt = time.Now()
	user.UpdatedAt = time.Now()
	user.DeletedAt = nil

	userClone, _ := Clone(*user)
	passwordMask := "********"
	userClone.Password = passwordMask
	jsonDocumentBytes, _ := json.Marshal(userClone)
	jsonDocument := strings.ReplaceAll(string(jsonDocumentBytes), `"`, "'")
	rawData := fmt.Sprintf("db.%s.%s(%s)", r.col.Name(), "InsertOne", jsonDocument)

	options := []logger.MaskingOptionDto{{
		MaskingField: "body.email",
		MaskingType:  logger.Email,
	}, {
		MaskingField: "body.password",
		MaskingType:  logger.Full,
	}}

	log.Info(logger.NewDBRequest(logger.INSERT, "insert user"), map[string]any{
		"raw":        rawData,
		"collection": r.col.Name(),
		"method":     "InsertOne",
		"body":       user,
	}, options...)

	result, err := r.col.InsertOne(ctx.Context, user)
	params.ResTime = time.Since(startTime).Milliseconds()
	if err != nil {
		params.Code = "50000"
		params.Description = err.Error()
		log.SetSummary(params).Error(logger.NewDBResponse(logger.INSERT, "response error"), map[string]any{
			"error": err.Error(),
		}, options...)
		return err
	}
	log.SetSummary(params).Info(logger.NewDBResponse(logger.INSERT, "insert user success"), map[string]any{
		"result": result,
	})

	return nil
}

func (r *userRepository) CheckUserExists(ctx *kp.Context, filter model.FilteredUser) (bool, error) {
	startTime := time.Now()
	params := logger.LogEventTag{
		Node:        "mongo",
		Command:     "count_user",
		Code:        "20000",
		Description: "success",
	}
	log := ctx.Log()

	jsonDocumentBytes, _ := json.Marshal(map[string]any{
		"$or": []map[string]any{
			{"email": filter.Email},
			{"phone": filter.Phone},
		},
	})
	jsonDocument := strings.ReplaceAll(string(jsonDocumentBytes), `"`, "'")
	rawData := fmt.Sprintf("%s.%s(%s)", r.col.Name(), "countDocuments", jsonDocument)
	options := []logger.MaskingOptionDto{{
		MaskingField: "body.email",
		MaskingType:  logger.Email,
	}, {
		MaskingField: "body.phone",
		MaskingType:  logger.Msisdn,
	}}
	log.Info(logger.NewDBRequest(logger.QUERY, "insert user"), map[string]any{
		"raw":        rawData,
		"collection": r.col.Name(),
		"method":     "CountDocuments",
		"body":       filter,
	}, options...)

	count, err := r.col.CountDocuments(ctx.Context, bson.M{
		"$or": []bson.M{
			{"email": filter.Email},
			{"phone": filter.Phone},
		},
	})
	params.ResTime = time.Since(startTime).Milliseconds()
	if err != nil {
		params.Code = "50000"
		params.Description = err.Error()

		log.SetSummary(params).Error(logger.NewDBResponse(logger.QUERY, "count user error"), map[string]any{
			"error": err.Error(),
		})
		return false, err
	}

	log.SetSummary(params).Info(logger.NewDBResponse(logger.QUERY, "count user success"), map[string]any{
		"count": count,
	})

	return count > 0, nil
}

func (r *userRepository) FindUser(ctx *kp.Context, filter model.FilteredUser) (*model.User, error) {
	startTime := time.Now()
	params := logger.LogEventTag{
		Node:        "mongo",
		Command:     "find_user",
		Code:        "20000",
		Description: "success",
	}
	log := ctx.Log()

	jsonDocumentBytes, _ := json.Marshal(map[string]any{
		"$or": []map[string]any{
			{"email": filter.Email},
			{"phone": filter.Phone},
		},
	})
	jsonDocument := strings.ReplaceAll(string(jsonDocumentBytes), `"`, "'")
	rawData := fmt.Sprintf("db.%s.%s(%s)", r.col.Name(), "FindOne", jsonDocument)

	option := []logger.MaskingOptionDto{{
		MaskingField: "body.email",
		MaskingType:  logger.Email,
	}, {
		MaskingField: "body.phone",
		MaskingType:  logger.Msisdn,
	}, {
		MaskingField: "body.password",
		MaskingType:  logger.Full,
	}}
	log.Info(logger.NewDBRequest(logger.QUERY, "find user"), map[string]any{
		"raw":        rawData,
		"collection": r.col.Name(),
		"method":     "FindOne",
		"body":       filter,
	}, option...)

	var user model.User
	err := r.col.FindOne(ctx.Context, bson.M{
		"$or": []bson.M{
			{"email": filter.Email},
			{"phone": filter.Phone},
		},
	}).Decode(&user)
	params.ResTime = time.Since(startTime).Milliseconds()
	if err != nil {
		if err == mongo.ErrNoDocuments {
			params.Code = "40400"
			params.Description = "data_not_found"
		} else {
			params.Code = "50000"
			params.Description = err.Error()
		}

		log.SetSummary(params).Error(logger.NewDBResponse(logger.QUERY, "find user error"), map[string]any{
			"error": err.Error(),
		})
		return nil, errors.New(params.Description)
	}

	log.SetSummary(params).Info(logger.NewDBResponse(logger.QUERY, "find user success"), map[string]any{
		"body": user,
	})

	return &user, nil
}

// func (r *userRepository) GetUserByID(id string) (*model.User, error) {
// 	// Implementation for fetching a user by ID from the database
// 	return nil, nil
// }

// func (r *userRepository) UpdateUser(user *model.User) error {
// 	// Implementation for updating a user in the database
// 	return nil
// }

// func (r *userRepository) DeleteUser(id string) error {
// 	// Implementation for deleting a user from the database
// 	return nil
// }
