package web

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/max-zit/emailzit/internal/store"
	"github.com/max-zit/emailzit/internal/update"
)

// The notice "a new version is available": administrators see a newer
// version at the top of every page. The version comes from the release
// check that runs anyway (signature-checked); nothing else is fetched.
// The × hides the notice for that user for five days, stored in the
// database so it holds in every browser; a version newer than the hidden
// one shows it again at once. Install only opens the Updates page: nothing
// is installed from the notice.

const updateNoticePause = 5 * 24 * time.Hour

// updateNotice is what the layout shows.
type updateNotice struct {
	Version   string // the newer release
	Installed string
	NotesURL  string
}

// releaseNotesURL is the public page of a release. Every release the
// server accepts carries our signature, so it is published there.
func releaseNotesURL(version string) string {
	return "https://github.com/Max-Zit/emailzit/releases/tag/v" + version
}

// showUpdateNotice decides whether a release is shown to a user who hid
// the notice for hiddenVersion until hiddenUntil.
func showUpdateNotice(available, hiddenVersion string, hiddenUntil *time.Time, now time.Time) bool {
	switch {
	case available == "":
		return false
	case hiddenVersion == "" || hiddenUntil == nil:
		return true
	case update.Newer(available, hiddenVersion):
		return true
	default:
		return !now.Before(*hiddenUntil)
	}
}

// availableRelease is the newer release the last check found, if any.
func (s *Server) availableRelease() string {
	s.upd.mu.Lock()
	m := s.upd.latest
	s.upd.mu.Unlock()
	if m == nil || !update.Newer(m.Version, s.Version) {
		return ""
	}
	return m.Version
}

// updateNoticeFor returns the notice for u on the page at path, or nil.
// Only administrators see it (they are the ones who may install), never
// customers or mailbox users, and never on the Updates page itself.
func (s *Server) updateNoticeFor(ctx context.Context, u *store.User, path string) *updateNotice {
	if u == nil || !u.IsStaff() || !u.IsAdmin() || path == "/settings/version" {
		return nil
	}
	v := s.availableRelease()
	if v == "" {
		return nil
	}
	hv, until, err := s.store.UpdateNoticeHidden(ctx, u.ID)
	if err != nil {
		s.log.Warn("update notice", "err", err)
		hv, until = "", nil
	}
	if !showUpdateNotice(v, hv, until, s.now()) {
		return nil
	}
	return &updateNotice{Version: v, Installed: s.Version, NotesURL: releaseNotesURL(v)}
}

// handleUpdateNoticeHide serves POST /settings/version/hide-notice and
// returns to the page the notice was on.
func (s *Server) handleUpdateNoticeHide(w http.ResponseWriter, r *http.Request) {
	if u, v := userFrom(r), s.availableRelease(); u != nil && v != "" {
		if err := s.store.HideUpdateNotice(r.Context(), u.ID, v, s.now().Add(updateNoticePause)); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	http.Redirect(w, r, backPath(r), http.StatusSeeOther)
}

// backPath is the page a form on it came from: a path on this console,
// never another site. Browsers read "/\host" like "//host" and drop tabs
// and line breaks, so safeNext refuses control characters as well.
func backPath(r *http.Request) string {
	back := ""
	if u, err := url.Parse(r.Referer()); err == nil && u.Path != "" {
		back = u.Path
		if u.RawQuery != "" {
			back += "?" + u.RawQuery
		}
	}
	return safeNext(back)
}
