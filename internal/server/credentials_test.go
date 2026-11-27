package server

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/template/html/v2"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"vpnpannel/internal/calendar"
	"vpnpannel/internal/config"
	"vpnpannel/internal/database"
	"vpnpannel/internal/models"
	"vpnpannel/internal/testutil"
)

func TestSettingsChangesAdminCredentials(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "credentials.db")), &gorm.Config{
		TranslateError: true,
		Logger:         logger.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	if err := db.AutoMigrate(&models.User{}, &models.AppSettings{}); err != nil {
		t.Fatal(err)
	}
	previousDB, previousConfig := database.DB, config.Current
	database.DB = db
	config.Current.JWTSecret = "test-admin-session-secret"
	t.Cleanup(func() { database.DB, config.Current = previousDB, previousConfig })

	const oldPassword = "initial-test-password"
	const newPassword = "updated-test-password"
	const newEmail = "updated@example.com"
	admin := models.User{
		Username: "admin", Email: "initial@example.com", Role: models.RoleSuperAdmin, IsActive: true,
		PasswordHash: fmt.Sprintf("%x", sha256.Sum256([]byte(oldPassword))),
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	other := models.User{Username: "support", Email: "support@example.com", Role: models.RoleSupport, IsActive: true}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}

	engine := html.New("../../web/templates", ".html")
	engine.AddFunc("fmtDate", func(tm *time.Time, system string) string {
		return calendar.FormatDateTime(tm, calendar.System(system))
	})
	engine.AddFunc("fmtTime", func(tm time.Time, system string) string {
		return calendar.FormatDateTime(&tm, calendar.System(system))
	})
	app := fiber.New(fiber.Config{Views: engine, ViewsLayout: "layout"})
	RegisterRoutes(app)

	login := func(email, password string) *http.Response {
		return testutil.DoForm(t, app, "POST", "/login", url.Values{"email": {email}, "password": {password}}, nil)
	}
	getCookie := func(resp *http.Response, name string) *http.Cookie {
		t.Helper()
		for _, cookie := range resp.Cookies() {
			if cookie.Name == name && cookie.Value != "" {
				return cookie
			}
		}
		t.Fatalf("expected a %s cookie with HTTP status %d, got none", name, resp.StatusCode)
		return nil
	}
	checkStatus := func(resp *http.Response, want int) {
		t.Helper()
		defer resp.Body.Close()
		if resp.StatusCode != want {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected HTTP %d, got %d: %s", want, resp.StatusCode, body)
		}
	}

	resp := login(admin.Email, oldPassword)
	checkStatus(resp, http.StatusFound)
	session := getCookie(resp, "admin_token")
	auth := func(req *http.Request) { req.AddCookie(session) }
	settings := "/admin/settings"
	resp = testutil.DoJSON(t, app, "GET", settings, nil, auth)
	body, err := io.ReadAll(resp.Body)
	checkStatus(resp, http.StatusOK)
	if err != nil {
		t.Fatal(err)
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([a-f0-9]{64})"`).FindSubmatch(body)
	if len(csrf) != 2 {
		t.Fatal("expected a session-bound token in the credentials form")
	}

	form := url.Values{
		"email":                 {newEmail},
		"current_password":      {oldPassword},
		"new_password":          {newPassword},
		"password_confirmation": {newPassword},
	}
	submit := func() *http.Response {
		return testutil.DoForm(t, app, "POST", settings+"/credentials", form, auth)
	}
	checkStatus(submit(), http.StatusForbidden)

	form.Set("csrf_token", string(csrf[1]))
	form.Set("current_password", "incorrect")
	checkStatus(submit(), http.StatusBadRequest)
	form.Set("current_password", oldPassword)
	form.Set("email", other.Email)
	checkStatus(submit(), http.StatusConflict)

	form.Set("email", newEmail)
	checkStatus(submit(), http.StatusFound)
	var changed models.User
	if err := db.First(&changed, admin.ID).Error; err != nil {
		t.Fatal(err)
	}
	if changed.Email != newEmail || !strings.HasPrefix(changed.PasswordHash, "$2") || !changed.CheckPassword(newPassword) {
		t.Fatal("expected the new email and hashed password on the same account")
	}

	resp = testutil.DoJSON(t, app, "GET", settings, nil, auth)
	checkStatus(resp, http.StatusFound)
	if resp.Header.Get("Location") != "/login" {
		t.Fatal("expected the previous session to require login again")
	}
	checkStatus(login(admin.Email, oldPassword), http.StatusUnauthorized)
	checkStatus(login(newEmail, oldPassword), http.StatusUnauthorized)
	resp = login(newEmail, newPassword)
	checkStatus(resp, http.StatusFound)
	session = getCookie(resp, "admin_token")
	checkStatus(testutil.DoJSON(t, app, "GET", settings, nil, auth), http.StatusOK)
}
