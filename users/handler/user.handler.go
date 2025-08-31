package handler

import (
	"net/http"
	"strings"

	"github.com/sing3demons/go-authorization/users/model"
	"github.com/sing3demons/go-authorization/users/service"
	"github.com/sing3demons/go-common-kp/kp/pkg/kp"
	"github.com/sing3demons/go-common-kp/kp/pkg/logger"
)

type UserHandler interface {
	CreateUser(ctx *kp.Context) error
	Login(ctx *kp.Context) error
	VerifyToken(ctx *kp.Context) error
}
type userHandler struct {
	service service.UserService
}

func NewUserHandler(service service.UserService) UserHandler {
	return &userHandler{service}
}

func (h *userHandler) CreateUser(ctx *kp.Context) error {
	options := []logger.MaskingOptionDto{{
		MaskingField: "body.password",
		MaskingType:  logger.Full,
	}, {
		MaskingField: "body.email",
		MaskingType:  logger.Email,
	}, {
		MaskingField: "body.phone",
		MaskingType:  logger.Msisdn,
	}}
	ctx.LogAuto(options...)
	var user model.User
	if err := ctx.Bind(&user); err != nil {
		ctx.Log().SetSummary(logger.LogEventTag{
			Node:        "client",
			Command:     "create_user",
			Code:        "400",
			Description: err.Error(),
		})
		return ctx.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid_request",
		})

	}
	ctx.Log().SetSummary(logger.LogEventTag{
		Node:    "client",
		Command: "create_user",
		Code:    "200",
	})

	if err := h.service.CreateUser(ctx, &user); err != nil {
		errMsg := err.Error()
		if errMsg == "user_exists" || errMsg == "data_exist" {
			return ctx.JSON(http.StatusForbidden, map[string]string{
				"error": errMsg,
			})
		}
		return ctx.JSON(http.StatusInternalServerError, map[string]string{
			"error": "server_error",
		})

	}

	return ctx.JSON(http.StatusCreated, map[string]string{
		"message": "User created successfully",
	})
}

func (s *userHandler) Login(ctx *kp.Context) error {
	options := []logger.MaskingOptionDto{{
		MaskingField: "body.password",
		MaskingType:  logger.Full,
	}, {
		MaskingField: "body.email",
		MaskingType:  logger.Email,
	}, {
		MaskingField: "body.phone",
		MaskingType:  logger.Msisdn,
	}}
	ctx.LogAuto(options...)
	var user model.User
	if err := ctx.Bind(&user); err != nil {
		ctx.Log().SetSummary(logger.LogEventTag{
			Node:        "client",
			Command:     "create_user",
			Code:        "400",
			Description: err.Error(),
		})
		return ctx.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid_request",
		})

	}
	ctx.Log().SetSummary(logger.LogEventTag{
		Node:    "client",
		Command: "create_user",
		Code:    "200",
	})

	token, err := s.service.Login(ctx, &user)
	if err != nil {
		return ctx.JSON(http.StatusUnauthorized, map[string]string{
			"error": err.Error(),
		})

	}

	return ctx.JSON(http.StatusOK, map[string]string{
		"token": token,
	})
}

func (s *userHandler) VerifyToken(ctx *kp.Context) error {
	ctx.LogAuto()

	params := logger.LogEventTag{
		Node:        "client",
		Command:     "verify_token",
		Code:        "",
		Description: "success",
	}

	var req struct {
		Token string `json:"token"`
	}

	var validateError []string
	if ctx.Method() == http.MethodGet {
		// token := ctx.Query().Get("token")
		headers := ctx.Headers()
		token := headers["Authorization"]
		if token == "" {
			validateError = append(validateError, "token is required")
		}
		// check Bearer
		if !strings.HasPrefix(token, "Bearer ") {
			validateError = append(validateError, "invalid token format")
		}

		req.Token = strings.TrimPrefix(token, "Bearer ")
	} else if ctx.Method() == http.MethodPost {
		if err := ctx.Bind(&req); err != nil {
			validateError = append(validateError, err.Error())
		}
	} else {
		validateError = append(validateError, "invalid method")
	}

	if len(validateError) > 0 {
		params.Code = "400"
		params.Description = strings.Join(validateError, ", ")
		ctx.Log().SetSummary(params)
		return ctx.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid_request",
		})
	}

	ctx.Log().SetSummary(params)

	claims, err := s.service.VerifyToken(ctx, req.Token)
	if err != nil {
		return ctx.JSON(http.StatusUnauthorized, map[string]any{
			"error": "invalid_token",
		})
	}

	return ctx.JSON(http.StatusOK, map[string]any{
		"claims": claims,
	})
}
