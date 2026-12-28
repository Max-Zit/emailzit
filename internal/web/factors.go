package web

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/auth"
	"github.com/max-zit/emailzit/internal/store"
)

// Second factors of an account (0.19, finding N8): several authenticator
// apps, each with its own secret and its own replay guard, and security
// keys or passkeys next to them. The panel sign-in and the mail user's
// sign-in share everything here; what differs is only the owner of the
// factors and the page they are shown on.
//
// Why several: one secret means that an app set up on one phone cannot be
// added to a second one, and a lost phone takes the whole account's factor
// with it. Why a limit: every app is one more code that is valid at the
// same moment, so five is the most (store.MaxTOTPFactors).

// factorView is one factor as the page shows it.
type factorView struct {
	ID         string
	Kind       string
	Name       string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	Key        bool
}

func viewFactors(list []*store.Factor) []factorView {
	out := make([]factorView, 0, len(list))
	for _, f := range list {
		out = append(out, factorView{ID: strconv.FormatInt(f.ID, 10), Kind: f.Kind, Name: f.Name,
			CreatedAt: f.CreatedAt, LastUsedAt: f.LastUsedAt, Key: f.Kind == store.FactorKey})
	}
	return out
}

// checkAppCode tries the code against every authenticator app of the
// account, one after the other, and returns the app it belonged to. The
// caller has already counted the try (loginGuard.attempt), so one wrong
// code is one failed try however many apps the account has.
//
// A code is accepted once: UseFactorStep writes the step of THAT app and
// fails if the same or a later step was already used, so the same code
// cannot be replayed, not even by two requests at the same moment.
func (s *Server) checkAppCode(ctx context.Context, ownerKind, ownerID, code string) (*store.Factor, bool) {
	list, err := s.store.FactorSecrets(ctx, ownerKind, ownerID)
	if err != nil {
		s.log.Error("reading the second factors", "owner", ownerKind+":"+ownerID, "err", err)
		return nil, false
	}
	for _, f := range list {
		if !f.App() || f.Secret == "" {
			continue
		}
		step, good := auth.TOTPVerify(f.Secret, code, s.now(), f.LastStep)
		if !good {
			continue
		}
		used, err := s.store.UseFactorStep(ctx, f.ID, step)
		if err != nil {
			s.log.Error("recording the time step of an app", "factor", f.ID, "err", err)
			return nil, false
		}
		if used {
			return f, true
		}
		// The step was taken in the meantime: this code is spent.
		return nil, false
	}
	return nil, false
}

// hasFactor reports whether the account has any second factor at all. It
// is what decides whether a sign-in asks for a code or sends the person to
// the set-up page; the old totp_enabled column is only kept in step for a
// roll-back (store/factors.go).
func (s *Server) hasFactor(ctx context.Context, ownerKind, ownerID string) bool {
	n, err := s.store.CountFactors(ctx, ownerKind, ownerID, "")
	if err != nil {
		s.log.Error("counting the second factors", "owner", ownerKind+":"+ownerID, "err", err)
		// Rather ask for a code than let somebody in without one.
		return true
	}
	return n > 0
}

// factorNoticeSubject and factorNoticeBody tell the account itself that a
// factor was added or removed, because somebody who took a session over
// would otherwise add a factor of their own in silence.
func factorNoticeSubject(added bool) string {
	if added {
		return "a second factor was added to your account"
	}
	return "a second factor was removed from your account"
}

func factorNoticeBody(what, name string, added bool) string {
	did := "was added to"
	if !added {
		did = "was removed from"
	}
	return "The " + what + " \"" + name + "\" " + did + " your EmailZit account.\n\n" +
		"If that was you, there is nothing to do. If it was not, somebody else can sign in as\n" +
		"you: change your password now and tell your administrator."
}

// factorKindWord names a factor kind in a message.
func factorKindWord(kind string) string {
	if kind == store.FactorKey {
		return "security key"
	}
	return "authenticator app"
}

// factorErrText is what the person reads when a change of the second
// factors did not go through. Only the messages this package writes itself
// are shown; anything else (a database error, say) is logged and answered
// with one sentence, so no raw error text reaches the page (the HostZit
// routine's fifth point, 2026-12-28).
func (s *Server) factorErrText(err error) string {
	switch {
	case errors.Is(err, store.ErrLastFactor), errors.Is(err, store.ErrTooManyFactors),
		errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrConflict):
		return storeErr(err)
	}
	var say store.FactorMessage
	if errors.As(err, &say) {
		return say.Error()
	}
	s.log.Error("a change of the second factors failed", "err", err)
	return "The change could not be saved. Try again."
}

// factorID reads the {fid} of a route.
func factorID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	return id
}

// webauthnParty is the relying party id (the host name without the port)
// and the origins the browser may report. A security key is bound to that
// host name, so a panel reached over a bare IP address cannot register one
// - the page says that instead of offering a button that cannot work.
func (s *Server) webauthnParty(r *http.Request) (rpID string, origins []string, ok bool) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" || isIPHost(host) {
		return "", nil, false
	}
	return host, []string{"https://" + r.Host, "https://" + host}, true
}

// isIPHost reports a bare address instead of a host name: a security key
// cannot be bound to one, so the page says so instead of offering it.
func isIPHost(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// userOwnerID is a panel user as the factor table names it.
func userOwnerID(u *store.User) string { return strconv.FormatInt(u.ID, 10) }

// firstFactorName is what the app set up at the first sign-in is called;
// the person can rename it on their account page afterwards.
const firstFactorName = "Authenticator"
