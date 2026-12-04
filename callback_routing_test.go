//nolint:goconst // The test spells out OAuth wire values and routes.
package browser

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	nestedCallback = "/admin/auth/sso/callback"
	callbackOrigin = "https://app.test"
)

func TestCallbackOptionDefaultAndCanonicalPath(t *testing.T) {
	values := validTestOptions()
	cfg, _, err := buildOptions(append(values[:4], values[5:]...))
	if err != nil || cfg.callbackURL() != callbackOrigin+defaultCallbackPath {
		t.Fatal("callback is not defaulted when omitted", err)
	}
	for _, path := range []string{
		"", "/", "/login", "/logout", "/./callback", "/%63allback", "/x/../callback",
		"//callback", "/callback?next=x", "/callback#x", "/callback/", "//evil.test/callback",
	} {
		values = validTestOptions()
		values[4] = WithCallback(callbackOrigin + path)
		if _, _, err := buildOptions(values); err == nil {
			t.Errorf("malformed callback accepted: %q", path)
		}
	}
	values[4] = WithCallback(callbackOrigin + nestedCallback)
	cfg, _, err = buildOptions(values)
	if err != nil || cfg.callbackPath() != nestedCallback {
		t.Fatal("valid callback path rejected", err)
	}
}

func TestCallbackCustomPathAndExplicitReauthentication(t *testing.T) {
	s, _ := testConformanceStore(t, conformanceSQLiteSingleBackend)
	a, p := conformanceApp(t, s)
	a.config.Callback = a.config.Origin + nestedCallback
	clientOIDC, err := newOIDC(t.Context(), a.config, "client-secret", p.server.Client().Transport, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	a.oidc = clientOIDC
	p.redirectURI = a.config.Callback
	client := &Client{app: a}
	cookie, normal := callbackBeginURL(t, a, client.Begin, nil)
	_, fresh := callbackBeginURL(t, a, client.BeginReauthentication, cookie)
	if normal.Get("prompt") != "" || fresh.Get("prompt") != "login" {
		t.Fatal("fresh reauthentication prompt was not scoped to explicit action")
	}
	for _, key := range []string{conformanceState, "nonce", "code_challenge"} {
		if normal.Get(key) == "" || fresh.Get(key) == "" || normal.Get(key) == fresh.Get(key) {
			t.Fatal("reauthentication did not replace", key)
		}
	}
	if fresh.Get("redirect_uri") != a.config.Callback || fresh.Get("code_challenge_method") != "S256" {
		t.Fatal("custom callback URL or PKCE missing")
	}
	for _, invalid := range []string{defaultCallbackPath, "/admin/auth/sso/%63allback", nestedCallback + "/"} {
		w := httptest.NewRecorder()
		if _, err := client.CallbackResult(w, customCallbackRequest(t, a, invalid, cookie, fresh.Get(conformanceState))); err == nil ||
			w.Code != http.StatusNotFound {
			t.Fatal("incorrect route accepted", invalid)
		}
	}
	w := httptest.NewRecorder()
	oldRequest := customCallbackRequest(t, a, nestedCallback, cookie, normal.Get(conformanceState))
	if _, err := client.CallbackResult(w, oldRequest); err == nil {
		t.Fatal("reauthentication left old state active")
	}
	p.mu.Lock()
	p.nonce = fresh.Get("nonce")
	p.challenge = fresh.Get("code_challenge")
	p.mu.Unlock()
	w = httptest.NewRecorder()
	outcome, err := client.CallbackResult(w, customCallbackRequest(t, a, nestedCallback, cookie, fresh.Get(conformanceState)))
	if err != nil || outcome.Proof().SessionReference() == "" || p.calls.Load() != 1 {
		t.Fatal("exact callback failed", err, w.Code)
	}
}

func callbackBeginURL(t *testing.T, a *app, begin http.HandlerFunc, cookie *http.Cookie) (*http.Cookie, url.Values) {
	t.Helper()
	if cookie == nil {
		rr := request(a, http.MethodGet, "/", nil, nil)
		cookies := rr.Result().Cookies()
		if rr.Code != http.StatusOK || len(cookies) != 1 {
			t.Fatal("browser session unavailable")
		}
		cookie = cookies[0]
	}
	row, err := a.store.load(t.Context(), digest(cookie.Value))
	if err != nil {
		t.Fatal(err)
	}
	// Even when present in an untrusted form, prompt cannot control either method.
	body := url.Values{testCallbackCSRFField: {row.CSRF}, "prompt": {"none"}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, a.config.Origin+"/login", strings.NewReader(body.Encode()))
	r.AddCookie(cookie)
	r.Header.Set("Origin", a.config.Origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	begin(w, r)
	target, err := url.Parse(w.Header().Get(testCallbackLocation))
	if w.Code != http.StatusSeeOther || err != nil {
		t.Fatal("begin failed", w.Code, err)
	}
	return cookie, target.Query()
}

func customCallbackRequest(t *testing.T, a *app, path string, cookie *http.Cookie, state string) *http.Request {
	t.Helper()
	q := url.Values{conformanceState: {state}, testCallbackCodeField: {testCallbackCode}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, a.config.Origin+path+"?"+q.Encode(), nil)
	r.AddCookie(cookie)
	return r
}

func TestDiscardCallbackRevokesOnlyTheJustCompletedLocalGeneration(t *testing.T) {
	for _, backend := range conformanceBackends() {
		t.Run(backend, func(t *testing.T) {
			store, _ := testConformanceStore(t, backend)
			a, p := conformanceApp(t, store)
			client := &Client{app: a}
			cookie, old := callbackOutcome(t, client, p, nil)
			_, active := callbackOutcome(t, client, p, cookie)
			before := p.requests.Load()
			if err := client.DiscardCallback(t.Context(), old); !errors.Is(err, ErrDenied) {
				t.Fatal("older callback cleared newer admission", err)
			}
			if err := client.Valid(t.Context(), active.Proof()); err != nil {
				t.Fatal("newer generation was removed", err)
			}
			if err := client.DiscardCallback(t.Context(), active); err != nil {
				t.Fatal("callback could not be discarded", err)
			}
			v, err := store.load(t.Context(), active.Proof().SessionReference())
			if err != nil || v.Status != "ended" || v.Proof != nil || len(v.Cipher) != 0 || p.requests.Load() != before {
				t.Fatal("callback discard retained proof or called issuer", err)
			}
			if err := client.DiscardCallback(t.Context(), active); !errors.Is(err, ErrDenied) {
				t.Fatal("callback discard could be replayed", err)
			}
		})
	}
}

func callbackOutcome(t *testing.T, c *Client, p *authority, cookie *http.Cookie) (*http.Cookie, CallbackOutcome) {
	t.Helper()
	cookie, state := beginCallbackLogin(t, c.app, p, cookie)
	o, err := c.CallbackResult(httptest.NewRecorder(), callbackRequest(t, c.app, cookie, state))
	if err != nil {
		t.Fatal(err)
	}
	return cookie, o
}
