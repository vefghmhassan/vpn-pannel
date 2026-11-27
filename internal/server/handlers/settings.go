package handlers

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/mail"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gofiber/fiber/v2"
	"gorm.io/gorm"

	"vpnpannel/internal/config"
	"vpnpannel/internal/database"
	"vpnpannel/internal/models"
)

func SettingsPage(c *fiber.Ctx) error {
	return renderSettings(c, "")
}

func renderSettings(c *fiber.Ctx, credentialsError string) error {
	var s models.AppSettings
	if err := database.DB.First(&s, 1).Error; err != nil {
		// ensure singleton exists
		s = models.AppSettings{ID: 1, CurrentVersion: "1.0.0"}
		_ = database.DB.FirstOrCreate(&s, models.AppSettings{ID: 1}).Error
	}
	account := settingsSuperAdmin(c)
	if account != nil {
		c.Set(fiber.HeaderCacheControl, "no-store")
	}
	return c.Render("settings/index", fiber.Map{
		"credentialsAccount": account,
		"credentialsCSRF":    settingsCredentialsCSRF(c),
		"credentialsError":   credentialsError,
		"title":              "تنظیمات برنامه",
		"s":                  s,
		"smartSelector":      s.SmartSelector == nil || *s.SmartSelector,
		"beforePing":         s.BeforePing == nil || *s.BeforePing,
		"backupSections":     BackupSections,
	})
}

func SettingsUpdate(c *fiber.Ctx) error {
	var s models.AppSettings
	if err := database.DB.First(&s, 1).Error; err != nil {
		s = models.AppSettings{ID: 1}
		_ = database.DB.Create(&s).Error
	}

	// checkboxes: presence means true
	s.AdsEnabledInSplash = c.FormValue("ads_enabled_in_splash") != ""
	s.UpdateEnable = c.FormValue("update_enable") != ""
	s.ShowAdsAfterSplash = c.FormValue("show_ads_after_splash") != ""
	s.ShowAdsOnMainPage = c.FormValue("show_ads_on_main_page") != ""
	s.AdsRewardEnabled = c.FormValue("ads_reward_enabled") != ""
	s.AdsAppOpenEnabled = c.FormValue("ads_app_open_enabled") != ""
	s.WheelEnabled = c.FormValue("wheel_enabled") != ""
	s.SplashDiverseServers = c.FormValue("splash_diverse_servers") != ""
	s.AdsMultiConfigEnabled = c.FormValue("ads_multi_config_enabled") != ""
	if c.FormValue("connection_settings_present") != "" {
		smartSelector := c.FormValue("smart_selector") != ""
		beforePing := c.FormValue("before_ping") != ""
		supportTitle := c.FormValue("support_title")
		s.SmartSelector = &smartSelector
		s.BeforePing = &beforePing
		s.SupportURL = strings.TrimSpace(c.FormValue("support_url"))
		s.SupportTitle = &supportTitle
	}
	if v := c.FormValue("current_version"); v != "" {
		s.CurrentVersion = v
	}

	if v := c.FormValue("ad_unit_id"); v != "" {
		s.AdUnitID = v
	}
	if v := c.FormValue("ads_reward_unit"); v != "" {
		s.AdsRewardUnit = v
	}
	if v := c.FormValue("ads_unit_open"); v != "" {
		s.AdsUnitOpen = v
	}
	if v := c.FormValue("app_domain"); v != "" {
		s.Domain = v
	}
	if v := c.FormValue("app_timer"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.AppTimer = n
		}
	}
	if v := c.FormValue("ads_application_id"); v != "" {
		s.AdsApplicationID = v
	}
	if v := c.FormValue("privacy_url"); v != "" {
		s.PrivacyURL = v
	}
	if v := c.FormValue("connected_timeout"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.ConnectedTimeoutSeconds = n
		}
	}
	if v := c.FormValue("reward_display_percent"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			if n < 0 {
				n = 0
			} else if n > 100 {
				n = 100
			}
			s.RewardDisplayPercent = n
		}
	}
	if v := c.FormValue("splash_conf_count"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			if n < 2 {
				n = 2
			}
			s.SplashConfCount = n
		}
	}
	if v := c.FormValue("ads_config_count"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.AdsConfigCount = n
		}
	}
	if v := c.FormValue("link_app"); v != "" {
		s.LinkApp = v
	}
	if v := c.FormValue("release_notes"); v != "" {
		s.ReleaseNotes = v
	}
	if v := c.FormValue("connection_timer"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			s.ConnectionTimer = n
		}
	}
	if v := c.FormValue("current_version_code"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.CurrentVersionCode = n
		}
	}

	if err := database.DB.Save(&s).Error; err != nil {
		return fiber.ErrInternalServerError
	}
	return c.Redirect("/admin/settings")
}

func SettingsDelete(c *fiber.Ctx) error {
	if err := database.DB.Delete(&models.AppSettings{}, 1).Error; err != nil {
		return fiber.ErrInternalServerError
	}
	return c.Redirect("/admin/settings")
}

func settingsSuperAdmin(c *fiber.Ctx) *models.User {
	user, _ := c.Locals("user").(*models.User)
	if user == nil || !user.IsActive || user.Role != models.RoleSuperAdmin {
		return nil
	}
	return user
}

// Bind the credential form token to the authenticated session and this action.
func settingsCredentialsCSRF(c *fiber.Ctx) string {
	session, _ := c.Locals("adminSessionToken").(string)
	if session == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(config.Current.JWTSecret))
	mac.Write([]byte("settings-credentials:"))
	mac.Write([]byte(session))
	return hex.EncodeToString(mac.Sum(nil))
}

func SettingsCredentialsUpdate(c *fiber.Ctx) error {
	account := settingsSuperAdmin(c)
	csrfToken := settingsCredentialsCSRF(c)
	if account == nil || csrfToken == "" || !hmac.Equal([]byte(csrfToken), []byte(c.FormValue("csrf_token"))) {
		return fiber.ErrForbidden
	}
	var form struct {
		Email                string `form:"email"`
		CurrentPassword      string `form:"current_password"`
		NewPassword          string `form:"new_password"`
		PasswordConfirmation string `form:"password_confirmation"`
	}
	if err := c.BodyParser(&form); err != nil {
		return fiber.ErrBadRequest
	}
	if !account.CheckPassword(form.CurrentPassword) {
		return renderSettings(c.Status(fiber.StatusBadRequest), "رمز فعلی درست نیست.")
	}

	email := strings.TrimSpace(form.Email)
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || utf8.RuneCountInString(email) > 120 {
		return renderSettings(c.Status(fiber.StatusBadRequest), "یک ایمیل معتبر وارد کنید.")
	}
	if form.NewPassword != form.PasswordConfirmation {
		return renderSettings(c.Status(fiber.StatusBadRequest), "تکرار رمز جدید با رمز جدید یکسان نیست.")
	}
	if email == account.Email && form.NewPassword == "" {
		return renderSettings(c.Status(fiber.StatusBadRequest), "ایمیل یا رمز عبور جدید را وارد کنید.")
	}

	updates := map[string]any{
		"email":               email,
		"credentials_version": gorm.Expr("credentials_version + 1"),
	}
	if form.NewPassword != "" {
		if utf8.RuneCountInString(form.NewPassword) < 8 || len(form.NewPassword) > 72 ||
			strings.TrimSpace(form.NewPassword) == "" {
			return renderSettings(c.Status(fiber.StatusBadRequest), "رمز جدید باید دست‌کم ۸ نویسه و حداکثر ۷۲ بایت باشد.")
		}
		if form.NewPassword == form.CurrentPassword {
			return renderSettings(c.Status(fiber.StatusBadRequest), "رمز جدید باید با رمز فعلی فرق داشته باشد.")
		}
		updated := *account
		if err := updated.SetPassword(form.NewPassword); err != nil {
			return fiber.ErrInternalServerError
		}
		updates["password_hash"] = updated.PasswordHash
	}

	result := database.DB.Model(&models.User{}).
		Where("id = ? AND credentials_version = ? AND is_active = ? AND role = ?", account.ID, account.CredentialsVersion, true, models.RoleSuperAdmin).
		Updates(updates)
	if errors.Is(result.Error, gorm.ErrDuplicatedKey) {
		return renderSettings(c.Status(fiber.StatusConflict), "این ایمیل قبلاً استفاده شده است.")
	}
	if result.Error != nil {
		return fiber.ErrInternalServerError
	}
	if result.RowsAffected != 1 {
		return fiber.ErrConflict
	}
	return Logout(c)
}
