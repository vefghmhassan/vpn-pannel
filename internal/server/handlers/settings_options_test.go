package handlers

import (
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/template/html/v2"
	"gorm.io/gorm"

	"vpnpannel/internal/calendar"
	"vpnpannel/internal/database"
	"vpnpannel/internal/models"
	"vpnpannel/internal/testutil"
)

func TestConnectionSettingsDefaultsAndExplicitValues(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "settings.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	if err := db.Exec("CREATE TABLE app_settings (id integer primary key)").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO app_settings (id) VALUES (1)").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.AppSettings{}); err != nil {
		t.Fatal(err)
	}
	previous := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = previous })

	engine := html.New("../../../web/templates", ".html")
	engine.AddFunc("fmtDate", func(tm *time.Time, system string) string {
		return calendar.FormatDateTime(tm, calendar.System(system))
	})
	engine.AddFunc("fmtTime", func(tm time.Time, system string) string {
		return calendar.FormatDateTime(&tm, calendar.System(system))
	})
	app := fiber.New(fiber.Config{Views: engine})
	app.Get("/api/v1/settings", ApiSettings)
	app.Get("/admin/settings", SettingsPage)
	app.Post("/admin/settings", SettingsUpdate)
	app.Get("/admin/settings/export", SettingsExport)
	readSettings := func() map[string]any {
		resp := testutil.DoJSON(t, app, "GET", "/api/v1/settings", nil, nil)
		var settings map[string]any
		testutil.DecodeJSON(t, resp, &settings)
		return settings
	}
	checkToggles := func(checked bool) {
		resp := testutil.DoJSON(t, app, "GET", "/admin/settings", nil, nil)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("settings page returned %d (%v): %s", resp.StatusCode, err, body)
		}
		for _, name := range []string{"smart_selector", "before_ping"} {
			input := regexp.MustCompile(`name="` + name + `"[^>]*`).Find(body)
			if input == nil || regexp.MustCompile(`\bchecked\b`).Match(input) != checked {
				t.Errorf("expected %s checked=%v, got %s", name, checked, input)
			}
		}
	}
	defaults := readSettings()
	if defaults["smart_selector"] != true || defaults["before_ping"] != true || defaults["support_title"] != models.DefaultSupportTitle {
		t.Fatalf("expected default connection settings after migration, got %v", defaults)
	}
	if _, exists := defaults["support_url"]; exists {
		t.Fatal("an unset support_url must let the app use its own default")
	}
	checkToggles(true)

	const supportURL = "https://example.com/help"
	resp := testutil.DoForm(t, app, "POST", "/admin/settings", url.Values{
		"connection_settings_present": {"1"},
		"support_url":                 {supportURL},
		"support_title":               {""},
	}, nil)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected a redirect after saving settings, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	checkToggles(false)
	resp = testutil.DoJSON(t, app, "GET", "/admin/settings/export?sections=1&config=1", nil, nil)
	var backup BackupPayload
	testutil.DecodeJSON(t, resp, &backup)
	if backup.AppSettings == nil {
		t.Fatal("expected app settings in exported backup")
	}
	if err := db.Delete(&models.AppSettings{}, 1).Error; err != nil {
		t.Fatal(err)
	}
	if err := upsertAppSettings(db, *backup.AppSettings); err != nil {
		t.Fatal(err)
	}
	if err := upsertAppSettings(db, AppSettingsBackup{}); err != nil {
		t.Fatal(err)
	}
	settings := readSettings()
	if settings["smart_selector"] != false || settings["before_ping"] != false || settings["support_title"] != "" || settings["support_url"] != supportURL {
		t.Fatalf("expected explicit connection settings to survive backup restore, got %v", settings)
	}
}
