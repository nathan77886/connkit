// Package colab implements the Google Colab session backend and runtime protocol.
package colab

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/nathan77886/connkit/internal/store"
	"golang.org/x/oauth2"
	"gorm.io/gorm"
)

// Public installed-app configuration shipped in google-colab-cli 0.8.1.
var google = oauth2.Config{
	ClientID:     "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com",
	ClientSecret: "d-FL95Q19q7MQmFpd7hHD0Ty",
	RedirectURL:  "https://sdk.cloud.google.com/applicationdefaultauthcode.html",
	Endpoint:     oauth2.Endpoint{AuthURL: "https://accounts.google.com/o/oauth2/auth", TokenURL: "https://oauth2.googleapis.com/token", AuthStyle: oauth2.AuthStyleInParams},
	Scopes:       []string{"openid", "https://www.googleapis.com/auth/userinfo.email", "https://www.googleapis.com/auth/cloud-platform", "https://www.googleapis.com/auth/colaboratory"},
}

type Service struct {
	Store *store.Store
	// Only local protocol fixtures replace the TLS connection.
	testTLS func(context.Context, string) (net.Conn, error)
}

type ADC struct {
	Type         string `json:"type"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
	QuotaProject string `json:"quota_project_id,omitempty"`
	TokenURI     string `json:"token_uri,omitempty"`
}

type pending struct {
	State, Verifier, Owner string
	Expires, Updated       time.Time
}

type authorization struct {
	Pending                                     *pending
	ClientID, ClientSecret, QuotaProject, Email string
	Token                                       oauth2.Token
}

type Status struct {
	Authorized  bool       `json:"authorized"`
	Refreshable bool       `json:"refreshable"`
	Expiry      *time.Time `json:"expiry,omitempty"`
	Email       string     `json:"account_email,omitempty"`
	Settings    Settings   `json:"settings"`
}

func key(id uint) string { return fmt.Sprintf("colab:auth:%d", id) }

func (s Service) load(ctx context.Context, id uint) (store.Connection, authorization, error) {
	var a authorization
	c, err := s.Store.ConnectionByIDAndType(ctx, id, store.Colab)
	if err != nil {
		return c, a, errors.New("select a Colab connection")
	}
	r, err := s.Store.GetSetting(ctx, key(id))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return c, a, nil
	}
	if err == nil {
		err = s.Store.Decrypt(r.Secret, &a)
	}
	return c, a, err
}

// Serialize grant changes and rotating refresh tokens across both processes.
// A write lock also works on SQLite. Route lookups share its single connection.
func (s Service) update(ctx context.Context, id uint, change func(Service, store.Connection, *authorization) error) error {
	if s.Store.IsR2() {
		return s.Store.WithR2OAuthLock(func() error {
			c, a, err := s.load(ctx, id)
			if err != nil {
				return err
			}
			if err = change(s, c, &a); err != nil {
				return err
			}
			raw, err := json.Marshal(a)
			if err != nil {
				return err
			}
			secret, err := s.Store.Encrypt(raw)
			if err != nil {
				return err
			}
			return s.Store.UpsertSetting(ctx, key(id), secret)
		})
	}
	return s.Store.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&store.Connection{}).Where("id = ? AND type = ?", id, store.Colab).UpdateColumn("updated_at", gorm.Expr("updated_at")).Error; err != nil {
			return err
		}
		db := *s.Store
		db.DB = tx
		s.Store = &db
		c, a, err := s.load(ctx, id)
		if err != nil {
			return err
		}
		if err = change(s, c, &a); err != nil {
			return err
		}
		raw, err := json.Marshal(a)
		if err != nil {
			return err
		}
		secret, err := db.Encrypt(raw)
		if err != nil {
			return err
		}
		return tx.Save(&store.Setting{Name: key(id), Secret: secret}).Error
	})
}

func (s Service) Status(ctx context.Context, id uint) (Status, error) {
	c, a, err := s.load(ctx, id)
	if err != nil {
		return Status{}, err
	}
	st := Status{Authorized: a.Token.Valid() || a.Token.RefreshToken != "", Refreshable: a.Token.RefreshToken != "", Email: a.Email}
	if !a.Token.Expiry.IsZero() {
		st.Expiry = &a.Token.Expiry
	}
	err = s.Store.Decrypt(c.Secret, &st.Settings)
	return st, err
}

func (s Service) Import(ctx context.Context, id uint, v ADC) error {
	if v.Type != "authorized_user" || (v.TokenURI != "" && v.TokenURI != google.Endpoint.TokenURL) {
		return errors.New("expected Google authorized_user ADC")
	}
	for _, x := range []string{v.ClientID, v.ClientSecret, v.RefreshToken} {
		if strings.TrimSpace(x) == "" || strings.ContainsAny(x, " \r\n\t\x00") || len(x) > 16384 {
			return errors.New("valid client_id, client_secret and refresh_token required")
		}
	}
	if strings.ContainsAny(v.QuotaProject, " \r\n\t\x00") {
		return errors.New("invalid quota_project_id")
	}
	return s.update(ctx, id, func(_ Service, _ store.Connection, a *authorization) error {
		*a = authorization{ClientID: v.ClientID, ClientSecret: v.ClientSecret, QuotaProject: v.QuotaProject, Token: oauth2.Token{RefreshToken: v.RefreshToken}}
		return nil
	})
}

func (s Service) Clear(ctx context.Context, id uint) error {
	if s.Store.IsR2() {
		return s.Store.WithR2OAuthLock(func() error {
			return s.Store.DeleteSettings(ctx, key(id))
		})
	}
	return s.Store.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Serialize with token exchange/refresh so a completed clear cannot be undone.
		if err := tx.Model(&store.Connection{}).Where("id = ? AND type = ?", id, store.Colab).UpdateColumn("updated_at", gorm.Expr("updated_at")).Error; err != nil {
			return err
		}
		return tx.Where("name = ?", key(id)).Delete(&store.Setting{}).Error
	})
}

type Flow struct {
	URL   string `json:"authorization_url"`
	State string `json:"state"`
}

func (s Service) Start(ctx context.Context, id uint, owner string) (Flow, error) {
	state, _, err := store.Token("colab_")
	if err != nil {
		return Flow{}, err
	}
	verifier := oauth2.GenerateVerifier()
	err = s.update(ctx, id, func(_ Service, c store.Connection, a *authorization) error {
		if !c.Enabled {
			return errors.New("enable Colab before authorizing")
		}
		a.Pending = &pending{state, verifier, owner, time.Now().Add(10 * time.Minute), c.UpdatedAt}
		return nil
	})
	if err != nil {
		return Flow{}, err
	}
	return Flow{google.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("prompt", "consent"), oauth2.SetAuthURLParam("token_usage", "remote")), state}, nil
}

// Email is a display hint from Google's HTTPS token response, never an identity
// used to grant access. ADC does not necessarily include an ID token.
func emailHint(t *oauth2.Token) string {
	jwt, _ := t.Extra("id_token").(string)
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct{ Email string }
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	return claims.Email
}

func (s Service) Exchange(ctx context.Context, id uint, owner, state, code string) error {
	if strings.TrimSpace(code) == "" || len(code) > 8192 {
		return errors.New("missing Google verification code")
	}
	var exchangeErr error
	err := s.update(ctx, id, func(s Service, c store.Connection, a *authorization) error {
		p := a.Pending
		if p == nil || !c.Enabled || p.Owner != owner || p.State != state || time.Now().After(p.Expires) || !c.UpdatedAt.Equal(p.Updated) {
			return errors.New("invalid or expired Colab flow; restart authorization")
		}
		a.Pending = nil
		t, err := google.Exchange(context.WithValue(ctx, oauth2.HTTPClient, s.client(c)), strings.TrimSpace(code), oauth2.VerifierOption(p.Verifier))
		if err != nil || !t.Valid() || t.RefreshToken == "" || t.Expiry.IsZero() {
			exchangeErr = errors.New("cannot exchange Google code, check consent and proxy before restarting authorization")
			return nil // commit consumption of this one-use flow
		}
		*a = authorization{ClientID: google.ClientID, ClientSecret: google.ClientSecret, Token: *t, Email: emailHint(t)}
		return nil
	})
	if err != nil {
		return err
	}
	return exchangeErr
}

func (s Service) access(ctx context.Context, c store.Connection) (string, error) {
	_, a, err := s.load(ctx, c.ID)
	if err != nil {
		return "", err
	}
	if a.Token.Valid() {
		return a.Token.AccessToken, nil
	}
	if a.Token.RefreshToken == "" {
		return "", errors.New("missing Colab authorization")
	}
	var token string
	err = s.update(ctx, c.ID, func(s Service, current store.Connection, a *authorization) error {
		if a.Token.RefreshToken == "" {
			return errors.New("missing Colab authorization")
		}
		if !a.Token.Valid() {
			cfg := google
			cfg.ClientID, cfg.ClientSecret = a.ClientID, a.ClientSecret
			t, err := cfg.TokenSource(context.WithValue(ctx, oauth2.HTTPClient, s.client(current)), &a.Token).Token()
			if err != nil || !t.Valid() || t.Expiry.IsZero() {
				return errors.New("cannot refresh Google token, check proxy and reauthorize Colab")
			}
			a.Token = *t
			if email := emailHint(t); email != "" {
				a.Email = email
			}
		}
		token = a.Token.AccessToken
		return nil
	})
	return token, err
}
