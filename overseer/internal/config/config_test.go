package config

import (
	"strings"
	"testing"
)

func fullEnv() map[string]string {
	return map[string]string{
		EnvPostgresDSN:      "postgres://localhost/openclaw",
		EnvListenAddr:       ":8080",
		EnvUpstreamBaseURL:  "http://localhost:11434/v1",
		EnvUpstreamAPIKey:   "sk-test",
		EnvToolRegistryPath: "/etc/openclaw/tools.json",
		EnvJWTIssuer:        "https://id.example.com",
		EnvJWTAudience:      "openclaw-gateway",
		EnvJWTPublicKeyPath: "/etc/openclaw/jwt.pub",
		EnvLlamaGuardURL:    "http://localhost:8000",
		EnvLightweightModel: "llama3.2:1b",
	}
}

func fakeGetenv(env map[string]string) getenv {
	return func(k string) string { return env[k] }
}

var allRequirementSets = map[string][]string{
	"gateway":    RequiredForGateway,
	"inspection": RequiredForInspection,
	"migrate":    RequiredForMigrate,
}

func TestRequire_PassesWhenEverythingIsSet(t *testing.T) {
	c := loadFrom(fakeGetenv(fullEnv()))
	for name, keys := range allRequirementSets {
		if err := c.Require(keys...); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Each missing variable must be named in the error. An operator should not have
// to read the source to find out which one they forgot.
func TestRequire_NamesEachMissingVariable(t *testing.T) {
	for name, keys := range allRequirementSets {
		for _, missing := range keys {
			env := fullEnv()
			delete(env, missing)

			err := loadFrom(fakeGetenv(env)).Require(keys...)
			if err == nil {
				t.Errorf("%s: missing %s produced no error", name, missing)
				continue
			}
			if !strings.Contains(err.Error(), missing) {
				t.Errorf("%s: error %q does not name %s", name, err, missing)
			}
		}
	}
}

// All of them at once should be reported together, not one per restart.
func TestRequire_ReportsEveryMissingVariableAtOnce(t *testing.T) {
	err := loadFrom(fakeGetenv(map[string]string{})).Require(RequiredForGateway...)
	if err == nil {
		t.Fatal("empty environment produced no error")
	}
	for _, key := range RequiredForGateway {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("error %q omits %s", err, key)
		}
	}
}

// A variable set to whitespace is not set.
func TestRequire_TreatsBlankAsMissing(t *testing.T) {
	env := fullEnv()
	env[EnvPostgresDSN] = "   "

	err := loadFrom(fakeGetenv(env)).Require(EnvPostgresDSN)
	if err == nil {
		t.Fatal("a whitespace-only value was accepted")
	}
	if !strings.Contains(err.Error(), EnvPostgresDSN) {
		t.Errorf("error %q does not name %s", err, EnvPostgresDSN)
	}
}

func TestLoad_TrimsSurroundingWhitespace(t *testing.T) {
	env := fullEnv()
	env[EnvJWTIssuer] = "  https://id.example.com\n"

	if got := loadFrom(fakeGetenv(env)).JWTIssuer; got != "https://id.example.com" {
		t.Errorf("JWTIssuer = %q, want %q", got, "https://id.example.com")
	}
}

// A requirement set that names a variable this package does not know about is
// a typo, and the one thing it must not do is quietly satisfy itself.
func TestRequire_UnknownKeyIsReportedMissing(t *testing.T) {
	err := loadFrom(fakeGetenv(fullEnv())).Require("POSTGRES_DNS")
	if err == nil {
		t.Fatal("an unrecognised variable name was accepted")
	}
	if !strings.Contains(err.Error(), "POSTGRES_DNS") {
		t.Errorf("error %q does not name the unrecognised variable", err)
	}
}

// Both boolean flags are opt-in by explicit truthy value, and everything else
// leaves them off. The direction matters in different ways: a mistyped
// CAPTURE_RAW_CONTENT that defaulted on would start storing prompts verbatim,
// and a mistyped PERSIST_DEMOTIONS that defaulted on would start restricting
// real people from thresholds nobody has calibrated.
func TestLoad_BooleanFlagsAreOptInOnly(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"1", true},
		{"true", true},
		{"TRUE", true},
		{"yes", true},
		{"on", true},
		{" true ", true},
		{"", false},
		{"0", false},
		{"false", false},
		{"no", false},
		// The ones that matter: plausible values that are not in the list.
		{"enabled", false},
		{"ture", false},
		{"y", false},
		{"2", false},
	}
	for _, c := range cases {
		t.Run(c.value, func(t *testing.T) {
			for _, key := range []string{EnvCaptureRawContent, EnvPersistDemotions} {
				env := fullEnv()
				env[key] = c.value
				cfg := loadFrom(fakeGetenv(env))

				got := cfg.CaptureRawContent
				if key == EnvPersistDemotions {
					got = cfg.PersistDemotions
				}
				if got != c.want {
					t.Errorf("%s=%q gave %v, want %v", key, c.value, got, c.want)
				}
			}
		})
	}
}

// The two flags are independent. Reading one where the other was meant would
// couple corpus capture to enforcement, which are opposite trade-offs.
func TestLoad_BooleanFlagsDoNotAlias(t *testing.T) {
	env := fullEnv()
	env[EnvPersistDemotions] = "true"
	cfg := loadFrom(fakeGetenv(env))

	if !cfg.PersistDemotions {
		t.Error("PERSIST_DEMOTIONS did not set PersistDemotions")
	}
	if cfg.CaptureRawContent {
		t.Error("PERSIST_DEMOTIONS also turned on raw-content capture")
	}
}
