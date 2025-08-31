package model

import (
	"time"
)

type User struct {
	ID            string     `bson:"_id,omitempty"`
	First_name    string     `json:"first_name" validate:"required,min=2,max=100"`
	Last_name     string     `json:"last_name" validate:"required,min=2,max=100"`
	Password      string     `json:"password" validate:"required,min=6"`
	Email         string     `json:"email" validate:"email,required"`
	Phone         string     `json:"phone" validate:"required"`
	Token         string     `json:"token,omitempty"`
	Role          string     `json:"role" validate:"required,eq=ADMIN|eq=USER"`
	Refresh_token string     `json:"refresh_token,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	DeletedAt     *time.Time `json:"deleted_at"`
	User_id       string     `json:"user_id"`
}

type FilteredUser struct {
	Email string `json:"email"`
	Phone string `json:"phone"`
}
