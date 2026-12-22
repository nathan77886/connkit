package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"gorm.io/gorm"
)

// CallRetention is the maximum age of retained call metadata.
const CallRetention = 7 * 24 * time.Hour

// Call records metadata only; never arguments, results or upstream error text.
type Call struct {
	ID           uint      `json:"id"`
	Actor        string    `json:"actor"`
	ConnectionID uint      `json:"connection_id"`
	Tool         string    `json:"tool"`
	Status       string    `json:"status"`
	DurationMS   int64     `json:"duration_ms"`
	CreatedAt    time.Time `json:"created_at" gorm:"index"`
}

// DeleteExpiredCalls removes call metadata older than the retention window.
func (s *Store) DeleteExpiredCalls(ctx context.Context, now time.Time) (int64, error) {
	if s.r2 != nil {
		cutoff := now.Add(-CallRetention)
		s.r2.mu.Lock()
		var deleted int64
		for id, c := range s.r2.calls {
			if c.CreatedAt.Before(cutoff) {
				delete(s.r2.calls, id)
				deleted++
			}
		}
		s.r2.mu.Unlock()
		return deleted, nil
	}
	result := s.DB.WithContext(ctx).Where("created_at < ?", now.Add(-CallRetention)).Delete(&Call{})
	return result.RowsAffected, result.Error
}

// AccessPolicy supplements process-level restrictions; both must allow a request.
type AccessPolicy struct {
	AnonymousCIDRs []string `json:"anonymous_cidrs"`
}

func (s *Store) AccessPolicy(ctx context.Context) (AccessPolicy, error) {
	row, err := s.GetSetting(ctx, "access")
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return AccessPolicy{}, nil
	}
	if err != nil {
		return AccessPolicy{}, err
	}
	var out AccessPolicy
	err = s.Decrypt(row.Secret, &out)
	return out, err
}

func (s *Store) SaveAccessPolicy(ctx context.Context, p AccessPolicy) error {
	if len(p.AnonymousCIDRs) > 256 {
		return errors.New("too many CIDRs")
	}
	for _, cidr := range p.AnonymousCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return errors.New("invalid CIDR")
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	secret, err := s.Encrypt(raw)
	if err != nil {
		return err
	}
	return s.UpsertSetting(ctx, "access", secret)
}
