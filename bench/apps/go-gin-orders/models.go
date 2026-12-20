package main

import "time"

type User struct {
	ID       uint   `gorm:"primaryKey" json:"id"`
	Email    string `gorm:"uniqueIndex" json:"email"`
	Name     string `json:"name"`
	Role     string `json:"role"`
	IsStaff  bool   `json:"is_staff"`
	Balance  int64  `json:"balance"`
	Password string `json:"-"`
}

type Order struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	UserID    uint      `gorm:"index" json:"user_id"`
	Reference string    `gorm:"index" json:"reference"`
	Status    string    `json:"status"`
	Total     int64     `json:"total"`
	CreatedAt time.Time `json:"created_at"`
}

type Coupon struct {
	ID       uint   `gorm:"primaryKey"`
	Code     string `gorm:"uniqueIndex"`
	Percent  int
	Redeemed bool
	UserID   uint
}
