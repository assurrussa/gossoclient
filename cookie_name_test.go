package browser

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const embeddedCookieName = "__Host-flint-sso"

func TestBrowserCookieNameOption(t *testing.T) {
	cfg, _, err := buildOptions(append(validTestOptions(), WithCookieName(embeddedCookieName)))
	if err != nil || cfg.browserCookieName() != embeddedCookieName {
		t.Fatal("custom cookie rejected", err)
	}
	cfg, _, err = buildOptions(validTestOptions())
	if err != nil || cfg.browserCookieName() != cookieName {
		t.Fatal("default cookie name changed", err)
	}
	for _, name := range []string{
		"", "__Host-", "__host-variant", "sso", "__Host-a=b", "__Host-a;b",
		"__Host-" + strings.Repeat("a", 140),
	} {
		if _, _, err := buildOptions(append(validTestOptions(), WithCookieName(name))); err == nil {
			t.Errorf("invalid cookie name accepted: %q", name)
		}
	}
}

func TestBrowserCookieNameIsolatesHostLogout(t *testing.T) {
	store, _ := testConformanceStore(t, conformanceSQLiteSingleBackend)
	a, p := conformanceApp(t, store)
	a.config.CookieName = embeddedCookieName
	cookie, _ := signedIn(t, a, p)
	if cookie.Name != embeddedCookieName {
		t.Fatal("wrong RP cookie")
	}
	client := &Client{app: a}
	for _, unrelated := range []bool{true, false} {
		r := requestForProof(t, a, cookie)
		legacy := &http.Cookie{
			Name: cookieName, Value: cookie.Value, Secure: true, HttpOnly: true,
			SameSite: http.SameSiteLaxMode, Path: "/",
		}
		if unrelated {
			r = requestForProof(t, a, legacy)
		} else {
			legacy.Value = strings.Repeat("x", 43)
			r.AddCookie(legacy)
		}
		_, err := client.Verify(r)
		if (unrelated && !errors.Is(err, ErrDenied)) || (!unrelated && err != nil) {
			t.Fatal("incorrect cookie selected for verification", err)
		}
	}
	r := hostLogoutRequest(t, a, cookie)
	r.Header.Add("Cookie", cookieName+`="unterminated`)
	w := httptest.NewRecorder()
	client.LogoutFromHost(w, r)
	cleared := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cleared) != 1 || cleared[0].Name != embeddedCookieName ||
		cleared[0].MaxAge != -1 || !cleared[0].Secure || !cleared[0].HttpOnly ||
		cleared[0].SameSite != http.SameSiteLaxMode || cleared[0].Path != "/" || cleared[0].Domain != "" {
		t.Fatal("host logout cleared the wrong cookie or attributes", w.Code)
	}
}
