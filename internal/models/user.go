package models

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	RoleSuperAdmin = "SUPER_ADMIN"
	RoleAdmin      = "ADMIN"
	RoleSupport    = "SUPPORT"
	RoleUser       = "USER"
)

type User struct {
	ID        uint `gorm:"primaryKey"`
	CreatedAt time.Time
	UpdatedAt time.Time

	Username     string `gorm:"uniqueIndex;size:64;not null"`
	Email        string `gorm:"uniqueIndex;size:120;not null"`
	PasswordHash string `gorm:"size:128;not null"`
	Role         string `gorm:"size:32;index;not null"`
	// Incremented when login details change to invalidate previously issued tokens.
	CredentialsVersion uint `gorm:"not null;default:0" json:"-"`
	// No GORM default: IsActive's zero value (false) must persist (deactivating
	// a user) — a `default:true` tag would make GORM skip false on save and let
	// the DB substitute true instead.
	IsActive    bool
	LastSeenAt  *time.Time
	ClientToken *string `gorm:"size:36;uniqueIndex"`

	// Referral program: a user's own shareable code, and who referred them (if anyone).
	InviteCode       *string `gorm:"size:6;uniqueIndex"`
	ReferredByUserID *uint   `gorm:"index"`

	// Absolute end of this user's ad-free window. Referral rewards stack onto it
	// rather than overwriting, so a second referral extends the window.
	RewardExpiresAt *time.Time
	// How many referrals have already paid a reward to this user, used to enforce
	// AppSettings.ReferralMaxRewardedInvites.
	RewardedReferralCount int `gorm:"not null;default:0"`
}

func (u *User) SetPassword(plain string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	u.PasswordHash = string(hash)
	return nil
}

func (u *User) CheckPassword(plain string) bool {
	if len(u.PasswordHash) != sha256.Size*2 {
		return len(plain) <= 72 && bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(plain)) == nil
	}
	// Existing accounts and backups may still carry the original SHA-256 hash.
	h := sha256.Sum256([]byte(plain))
	return subtle.ConstantTimeCompare([]byte(u.PasswordHash), []byte(hex.EncodeToString(h[:]))) == 1
}

type MobileDevice struct {
	ID        uint `gorm:"primaryKey"`
	CreatedAt time.Time
	UpdatedAt time.Time

	UserID     uint   `gorm:"uniqueIndex:uniq_user_device"`
	DeviceID   string `gorm:"size:128;uniqueIndex:uniq_user_device"`
	FCMToken   string `gorm:"size:512"`
	LastSeenAt *time.Time
}
