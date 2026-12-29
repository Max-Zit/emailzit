package web

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/max-zit/emailzit/internal/store"
)

// uiTexts collects the English texts of the console: template {{.T "…"}}
// calls and the messages in the Go code that reach the page.
func uiTexts(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	tmpl := regexp.MustCompile(`\.T "((?:[^"\\]|\\.)+)"`)
	files, _ := filepath.Glob("templates/*.html")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range tmpl.FindAllStringSubmatch(string(b), -1) {
			out[unescapeText(m[1])] = true
		}
	}
	// Go: messages passed to translate/T/redirect/show*/fail and errors.
	goMsg := regexp.MustCompile(`(?:translate\([^,\n]+, |uiErrf?\(|\.T\(|fail\(|redirect\(w, r, [^\n]*?, |redirectErr\(w, r, [^,\n]+, |bounceErr\(w, r, [^,\n]+, |show\w+\(w, r, http\.Status\w+, [^"\n]*?|factorError\(w, r, o, http\.Status\w+, |errors\.New\(|FactorMessage\(|uiMsg\(|label\()"((?:[^"\\]|\\.)+)"`)
	for _, dir := range []string{".", "../store", "../webmail", "../sieve"} {
		gofiles, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range gofiles {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, _ := os.ReadFile(f)
			for _, m := range goMsg.FindAllStringSubmatch(string(b), -1) {
				if m[1] != "" {
					out[unescapeText(m[1])] = true
				}
			}
		}
	}
	// Composed elsewhere: the password policy and store errors.
	out["the password must be between 12 and 256 characters"] = true
	out["The name is already used."] = true
	out["Not found."] = true
	out["The mail server refused the message: %s"] = true
	out[savedNotApplied] = true
	out[errFactorProof] = true
	out["The code of the new app is wrong. Check that the time of the phone is correct and try again."] = true
	out[errNoZone.Error()] = true
	out[oldHostZitNote] = true
	out[unreachableNote] = true
	out[conflictNote] = true
	out[refusedNote] = true
	out[acmeRefusedText] = true
	// The sign-in page translates this one itself (translate(), not p.T),
	// and the reasons of a skipped certificate name come out of
	// internal/acmecert, which this extractor does not read. Without them
	// here "i18n prune" would throw their translations away.
	out["There is no setup token. Restart the server: it makes one when it has no users."] = true
	out["the name does not resolve"] = true
	out["the name points at another server"] = true
	out["the mail host is not ready"] = true
	// factorErrText answers with this when the error is not one of ours.
	out["The change could not be saved. Try again."] = true
	// notes of the DNS records
	for _, r := range mailRecords(&store.Domain{Name: "example.com"}, MailSettings{Hostname: "mail.example.com"}, &store.DKIMKey{Domain: "example.com", Selector: "s"}) {
		out[r.Note] = true
	}
	for _, p := range DocPages {
		out[p.Title] = true
	}
	return out
}

// unescapeText turns a quoted text from the source into the text itself.
func unescapeText(s string) string { return strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(s) }

func TestCatalogsComplete(t *testing.T) {
	texts := uiTexts(t)
	// EZ_I18N_DUMP=file writes the list of texts (tools/i18n uses it).
	if p := os.Getenv("EZ_I18N_DUMP"); p != "" {
		keys := make([]string, 0, len(texts))
		for k := range texts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b, _ := json.MarshalIndent(keys, "", " ")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	verb := regexp.MustCompile(`%[dsv]`)
	for _, l := range Languages[1:] {
		var missing []string
		for k := range texts {
			if catalogs[l.Code][k] == "" {
				missing = append(missing, k)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Errorf("%s: %d texts without a translation:\n%s", l.Code, len(missing), strings.Join(missing, "\n"))
		}
		// Format verbs must survive the translation.
		for k, v := range catalogs[l.Code] {
			if strings.Join(verb.FindAllString(k, -1), "") != strings.Join(verb.FindAllString(v, -1), "") {
				t.Errorf("%s: format verbs differ: %q → %q", l.Code, k, v)
			}
		}
	}
}

func TestTemplatesParse(t *testing.T) {
	m, err := loadTemplates()
	if err != nil {
		t.Fatal(err)
	}
	if len(m) < 12 {
		t.Fatalf("only %d pages", len(m))
	}
}

func TestCatalogNoDuplicateKeys(t *testing.T) {
	raw, err := i18nFS.ReadFile("i18n/sr.json")
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if _, err := d.Token(); err != nil { // {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			t.Fatal(err)
		}
		if seen[k.(string)] {
			t.Errorf("duplicate key %q", k)
		}
		seen[k.(string)] = true
		if _, err := d.Token(); err != nil { // value
			t.Fatal(err)
		}
	}
}
