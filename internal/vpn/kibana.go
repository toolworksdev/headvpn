package vpn

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/toolworksdev/headvpn/internal/config"
	"github.com/toolworksdev/headvpn/internal/idp/keycloak"
	"github.com/toolworksdev/headvpn/internal/kibana"
	"github.com/toolworksdev/headvpn/internal/session"
)

// KibanaOptions controls session reuse and warning reporting.
type KibanaOptions struct {
	NewLogin, ForgetSession bool
	Warn                    func(string)
}

type kibanaRun struct {
	ctx                    context.Context
	k                      config.Kibana
	d                      Deps
	o                      KibanaOptions
	binding                session.Binding
	since                  time.Time
	c                      *kibana.Client
	app, idp               *session.Jar
	st                     *session.State
	logged, memory, warned bool
}

// KibanaQuery bounds login and queries, serializing renewal and retrying expiry once.
func KibanaQuery(ctx context.Context, name string, k config.Kibana, path string, body []byte, d Deps, o KibanaOptions) (int, []byte, error) {
	if d.Now == nil {
		d.Now = time.Now
	}
	since := d.Now()
	ctx, cancel := context.WithTimeout(ctx, k.Timeout())
	defer cancel()
	r := &kibanaRun{ctx: ctx, k: k, d: d, o: o, since: since, binding: session.Binding{Profile: name, Username: k.Username, URL: strings.TrimRight(k.URL, "/"), IdP: k.IdP, Origin: k.IdPOrigin}}
	if o.ForgetSession {
		release, err := d.Sessions.Lock(ctx, name, true)
		if err != nil {
			return 0, nil, err
		}
		defer release()
		return 0, nil, d.Sessions.Forget(name)
	}
	var err error
	r.c, err = kibana.New(k.URL, k.IdPOrigin)
	if err != nil {
		return 0, nil, err
	}
	r.c.SetTransport(d.AppTransport)
	if !o.NewLogin {
		r.load()
	}
	if r.st == nil || o.NewLogin {
		r.st, err = r.renew(o.NewLogin)
		if err != nil {
			return 0, nil, err
		}
	}
	status, out, err := r.query(path, body)
	if errors.Is(err, kibana.ErrExpired) && !r.logged {
		r.st, err = r.renew(false)
		if err != nil {
			return 0, nil, err
		}
		return r.query(path, body)
	}
	return status, out, err
}

func (r *kibanaRun) warn() {
	if !r.warned && r.o.Warn != nil {
		r.o.Warn("could not persist kibana session")
	}
	r.warned = true
}

func (r *kibanaRun) load() {
	r.st = r.d.Sessions.Load(r.ctx, r.binding)
	if r.st != nil {
		r.install(r.st)
	}
}

func (r *kibanaRun) install(st *session.State) {
	r.app = session.NewJar(r.d.Now, st.App)
	r.idp = session.NewJar(r.d.Now, st.IdP)
	r.c.SetJar(r.app)
}

func (r *kibanaRun) login(silent bool) error {
	r.app = session.NewJar(r.d.Now, nil)
	r.c.SetJar(r.app)
	l := &keycloak.Login{Origin: r.k.IdPOrigin, SilentOnly: silent, WAF: r.d.WAF, WAFCache: r.d.WAFCache}
	if !silent {
		r.idp = session.NewJar(r.d.Now, nil)
		var err error
		l, err = buildLogin(r.ctx, r.k.AsProfile(), r.d)
		if err != nil {
			return err
		}
	}
	h := &http.Client{}
	if r.d.HTTP != nil {
		copy := *r.d.HTTP
		h = &copy
	}
	h.Jar = r.idp
	l.Client = h
	return r.c.Login(r.ctx, l.Run)
}

// renew holds the profile lock through reload, login and save. A different
// generation means a preceding lock holder already renewed this session.
func (r *kibanaRun) renew(force bool) (*session.State, error) {
	release, err := r.d.Sessions.Lock(r.ctx, r.binding.Profile, true)
	if err != nil {
		if r.ctx.Err() != nil {
			return nil, r.ctx.Err()
		}
		if !errors.Is(err, session.ErrUnavailable) {
			return nil, err
		}
		r.memory = true
		r.warn()
	} else {
		defer release()
	}
	if !r.memory && r.d.Sessions.RejectedSince(r.binding.Profile, r.since) {
		return nil, fmt.Errorf("concurrent login was rejected: %w", keycloak.ErrRejected)
	}
	var latest *session.State
	if !force && !r.memory {
		latest = r.d.Sessions.Load(r.ctx, r.binding)
	}
	if !force && latest != nil && (r.st == nil || latest.Generation != r.st.Generation) {
		r.install(latest)
		return latest, nil
	}
	err = keycloak.ErrSSOExpired
	if !force && latest != nil {
		r.idp = session.NewJar(r.d.Now, latest.IdP)
		err = r.login(true)
	}
	if errors.Is(err, keycloak.ErrSSOExpired) || errors.Is(err, kibana.ErrAssertionRefused) {
		err = r.login(false)
	}
	if err != nil {
		if Rejected(err) && !r.memory {
			if r.d.Sessions.Reject(r.binding.Profile, r.d.Now()) != nil {
				r.warn()
			}
		}
		return nil, fmt.Errorf("kibana login failed: %w", err)
	}
	fresh := &session.State{Binding: r.binding, Generation: session.Generation(), App: r.app.Snapshot(), IdP: r.idp.Snapshot()}
	r.logged = true
	if !r.memory && r.d.Sessions.Save(r.ctx, fresh) != nil {
		r.warn()
	}
	if !r.memory && r.d.Sessions.ClearRejection(r.binding.Profile) != nil {
		r.warn()
	}
	return fresh, nil
}

func (r *kibanaRun) query(path string, body []byte) (int, []byte, error) {
	before := r.app.Revision()
	status, out, err := r.c.Get(r.ctx, path, body)
	if !r.memory && r.app.Revision() != before {
		if release, e := r.d.Sessions.Lock(r.ctx, r.binding.Profile, false); e == nil {
			current := r.d.Sessions.Load(r.ctx, r.binding)
			if current != nil && current.Generation == r.st.Generation {
				current.App = r.app.Snapshot()
				if r.d.Sessions.Save(r.ctx, current) != nil {
					r.warn()
				}
			}
			release()
		}
	}
	if err != nil && !errors.Is(err, kibana.ErrExpired) {
		return status, nil, fmt.Errorf("kibana query failed: %w", err)
	}
	return status, out, err
}
