package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// IsR2 reports whether the store uses the stateless R2 backend.
func (s *Store) IsR2() bool {
	return s.r2 != nil
}

// Ping verifies that the underlying configuration store is healthy.
func (s *Store) Ping(ctx context.Context) error {
	if s.r2 != nil {
		_, err := s.r2.ensureFresh(ctx)
		return err
	}
	db, err := s.DB.DB()
	if err != nil {
		return err
	}
	return db.PingContext(ctx)
}

// Refresh forces an immediate conditional refresh from R2 (no-op for DB stores).
func (s *Store) Refresh(ctx context.Context) (bool, string, error) {
	if s.r2 == nil {
		return false, "", nil
	}
	return s.r2.refresh(ctx)
}

// ConnectionByID returns an enabled connection by ID.
func (s *Store) ConnectionByID(ctx context.Context, id uint) (Connection, error) {
	if s.r2 != nil {
		snap, err := s.r2.ensureFresh(ctx)
		if err != nil {
			return Connection{}, err
		}
		c, ok := snap.connsByID[id]
		if !ok || !c.Enabled {
			return Connection{}, gorm.ErrRecordNotFound
		}
		return c, nil
	}
	var c Connection
	err := s.DB.WithContext(ctx).Where("id = ? AND enabled = ?", id, true).First(&c).Error
	return c, err
}

// ConnectionByIDAndType returns a connection by ID and type (including disabled ones).
func (s *Store) ConnectionByIDAndType(ctx context.Context, id uint, typ string) (Connection, error) {
	if s.r2 != nil {
		snap, err := s.r2.ensureFresh(ctx)
		if err != nil {
			return Connection{}, err
		}
		c, ok := snap.connsByID[id]
		if !ok || c.Type != typ {
			return Connection{}, gorm.ErrRecordNotFound
		}
		return c, nil
	}
	var c Connection
	err := s.DB.WithContext(ctx).First(&c, "id = ? AND type = ?", id, typ).Error
	return c, err
}

// ProxyByID returns a proxy definition by ID.
func (s *Store) ProxyByID(ctx context.Context, id uint) (Proxy, error) {
	if s.r2 != nil {
		snap, err := s.r2.ensureFresh(ctx)
		if err != nil {
			return Proxy{}, err
		}
		p, ok := snap.proxiesByID[id]
		if !ok {
			return Proxy{}, gorm.ErrRecordNotFound
		}
		return p, nil
	}
	var p Proxy
	err := s.DB.WithContext(ctx).First(&p, id).Error
	return p, err
}

// KeyByDigest returns an API key by its SHA-256 digest.
func (s *Store) KeyByDigest(ctx context.Context, digest string) (Key, error) {
	if s.r2 != nil {
		snap, err := s.r2.ensureFresh(ctx)
		if err != nil {
			return Key{}, err
		}
		k, ok := snap.keysByDigest[digest]
		if !ok {
			return Key{}, gorm.ErrRecordNotFound
		}
		return k, nil
	}
	var key Key
	err := s.DB.WithContext(ctx).Where("digest = ?", digest).First(&key).Error
	return key, err
}

// GetSetting reads an encrypted service setting by name.
func (s *Store) GetSetting(ctx context.Context, name string) (Setting, error) {
	if s.r2 != nil {
		snap, err := s.r2.ensureFresh(ctx)
		if err != nil {
			return Setting{}, err
		}
		s.r2.mu.RLock()
		row, ok := snap.settingsByKey[name]
		s.r2.mu.RUnlock()
		if !ok {
			return Setting{}, gorm.ErrRecordNotFound
		}
		return row, nil
	}
	var row Setting
	err := s.DB.WithContext(ctx).First(&row, "name = ?", name).Error
	return row, err
}

// ListSettingsByPrefix returns all settings matching exact or starting with prefix, ordered by name.
func (s *Store) ListSettingsByPrefix(ctx context.Context, exact, prefix string) ([]Setting, error) {
	if s.r2 != nil {
		snap, err := s.r2.ensureFresh(ctx)
		if err != nil {
			return nil, err
		}
		s.r2.mu.RLock()
		out := make([]Setting, 0)
		for k, v := range snap.settingsByKey {
			if k == exact || strings.HasPrefix(k, prefix) {
				out = append(out, v)
			}
		}
		s.r2.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out, nil
	}
	var rows []Setting
	err := s.DB.WithContext(ctx).Where("name = ? OR name LIKE ?", exact, prefix+"%").Order("name").Find(&rows).Error
	return rows, err
}

// UpsertSetting stores an encrypted service setting.
func (s *Store) UpsertSetting(ctx context.Context, name, secret string) error {
	if s.r2 != nil {
		return s.r2.persistSetting(ctx, name, secret)
	}
	return s.DB.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "name"}},
		DoUpdates: clause.AssignmentColumns([]string{"secret", "updated_at"}),
	}).Create(&Setting{Name: name, Secret: secret, UpdatedAt: time.Now()}).Error
}

// DeleteSettings removes settings by name.
func (s *Store) DeleteSettings(ctx context.Context, names ...string) error {
	if len(names) == 0 {
		return nil
	}
	if s.r2 != nil {
		s.r2.mu.Lock()
		if s.r2.snap != nil {
			for _, name := range names {
				delete(s.r2.snap.settingsByKey, name)
				delete(s.r2.snap.bundle.Settings, name)
			}
		}
		s.r2.mu.Unlock()
		return nil
	}
	return s.DB.WithContext(ctx).Where("name IN ?", names).Delete(&Setting{}).Error
}

// WithR2OAuthLock serializes in-process OAuth token refreshes in R2 mode.
func (s *Store) WithR2OAuthLock(fn func() error) error {
	if s.r2 == nil {
		return fn()
	}
	s.r2.oauthMu.Lock()
	defer s.r2.oauthMu.Unlock()
	return fn()
}

// CreateFile records a staged upload transfer.
func (s *Store) CreateFile(ctx context.Context, file *File) error {
	if s.r2 != nil {
		s.r2.mu.Lock()
		defer s.r2.mu.Unlock()
		if file.CreatedAt.IsZero() {
			file.CreatedAt = s.r2.now().UTC()
		}
		s.r2.files[file.ID] = *file
		return nil
	}
	return s.DB.WithContext(ctx).Create(file).Error
}

// GetFile looks up a staged upload transfer by ID.
func (s *Store) GetFile(ctx context.Context, id string) (File, error) {
	if s.r2 != nil {
		s.r2.mu.RLock()
		f, ok := s.r2.files[id]
		s.r2.mu.RUnlock()
		if !ok {
			return File{}, gorm.ErrRecordNotFound
		}
		return f, nil
	}
	var file File
	err := s.DB.WithContext(ctx).First(&file, "id = ?", id).Error
	return file, err
}

// GetOwnedFile looks up a staged upload transfer owned by actor.
func (s *Store) GetOwnedFile(ctx context.Context, id, owner string) (File, error) {
	if s.r2 != nil {
		s.r2.mu.RLock()
		f, ok := s.r2.files[id]
		s.r2.mu.RUnlock()
		if !ok || f.Owner != owner {
			return File{}, gorm.ErrRecordNotFound
		}
		return f, nil
	}
	var file File
	err := s.DB.WithContext(ctx).Where("id = ? AND owner = ?", id, owner).First(&file).Error
	return file, err
}

// TransitionFileStatus atomically transitions a staged file from one status to another.
func (s *Store) TransitionFileStatus(ctx context.Context, id, from, to string) (bool, error) {
	if s.r2 != nil {
		s.r2.mu.Lock()
		defer s.r2.mu.Unlock()
		f, ok := s.r2.files[id]
		if !ok || f.Status != from {
			return false, nil
		}
		f.Status = to
		s.r2.files[id] = f
		return true, nil
	}
	res := s.DB.WithContext(ctx).Model(&File{}).Where("id = ? AND status = ?", id, from).Update("status", to)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

// ListOwnedFiles returns recent staged upload transfers for owner.
func (s *Store) ListOwnedFiles(ctx context.Context, owner string, limit int) ([]File, error) {
	if s.r2 != nil {
		s.r2.mu.RLock()
		out := make([]File, 0)
		for _, f := range s.r2.files {
			if f.Owner == owner {
				out = append(out, f)
			}
		}
		s.r2.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
		if limit > 0 && len(out) > limit {
			out = out[:limit]
		}
		return out, nil
	}
	out := []File{}
	err := s.DB.WithContext(ctx).Where("owner = ?", owner).Order("created_at DESC").Limit(limit).Find(&out).Error
	return out, err
}

// RecordCall creates an invocation audit record.
func (s *Store) RecordCall(ctx context.Context, record *Call) error {
	if s.r2 != nil {
		s.r2.mu.Lock()
		defer s.r2.mu.Unlock()
		s.r2.nextCall++
		record.ID = s.r2.nextCall
		if record.CreatedAt.IsZero() {
			record.CreatedAt = s.r2.now().UTC()
		}
		// Keep memory bounded in long-lived containers.
		if len(s.r2.calls) >= 1000 {
			for k := range s.r2.calls {
				if k+500 < record.ID {
					delete(s.r2.calls, k)
				}
			}
		}
		s.r2.calls[record.ID] = *record
		return nil
	}
	return s.DB.WithContext(ctx).Create(record).Error
}

// FinishCall updates an invocation audit record with its final status and duration.
func (s *Store) FinishCall(ctx context.Context, id uint, status string, durationMS int64) error {
	if s.r2 != nil {
		s.r2.mu.Lock()
		if c, ok := s.r2.calls[id]; ok {
			c.Status = status
			c.DurationMS = durationMS
			s.r2.calls[id] = c
		}
		s.r2.mu.Unlock()
		return nil
	}
	if id == 0 {
		return errors.New("missing call id")
	}
	return s.DB.WithContext(ctx).Model(&Call{ID: id}).Updates(map[string]any{"status": status, "duration_ms": durationMS}).Error
}

func colabLeaseKey(connectionID uint, endpoint string) string {
	return fmt.Sprintf("%d:%s", connectionID, endpoint)
}

// ListColabLeases returns all tracked Colab leases for a connection.
func (s *Store) ListColabLeases(ctx context.Context, connectionID uint) ([]ColabLease, error) {
	if s.r2 != nil {
		s.r2.mu.RLock()
		out := make([]ColabLease, 0)
		for _, l := range s.r2.colabLeases {
			if l.ConnectionID == connectionID {
				out = append(out, l)
			}
		}
		s.r2.mu.RUnlock()
		return out, nil
	}
	var leases []ColabLease
	err := s.DB.WithContext(ctx).Where("connection_id = ?", connectionID).Find(&leases).Error
	return leases, err
}

// CreateColabLease records a new Colab runtime lease.
func (s *Store) CreateColabLease(ctx context.Context, lease *ColabLease) error {
	if s.r2 != nil {
		s.r2.mu.Lock()
		s.r2.colabLeases[colabLeaseKey(lease.ConnectionID, lease.Endpoint)] = *lease
		s.r2.mu.Unlock()
		return nil
	}
	return s.DB.WithContext(ctx).Create(lease).Error
}

// DeleteColabLease removes a Colab runtime lease.
func (s *Store) DeleteColabLease(ctx context.Context, connectionID uint, endpoint string) error {
	if s.r2 != nil {
		s.r2.mu.Lock()
		delete(s.r2.colabLeases, colabLeaseKey(connectionID, endpoint))
		s.r2.mu.Unlock()
		return nil
	}
	return s.DB.WithContext(ctx).Where("connection_id = ? AND endpoint = ?", connectionID, endpoint).Delete(&ColabLease{}).Error
}

// ListExpiredColabLeases returns all Colab leases whose expiry is at or before now.
func (s *Store) ListExpiredColabLeases(ctx context.Context, now time.Time) ([]ColabLease, error) {
	if s.r2 != nil {
		s.r2.mu.RLock()
		out := make([]ColabLease, 0)
		for _, l := range s.r2.colabLeases {
			if !l.ExpiresAt.After(now) {
				out = append(out, l)
			}
		}
		s.r2.mu.RUnlock()
		return out, nil
	}
	var leases []ColabLease
	err := s.DB.WithContext(ctx).Where("expires_at <= ?", now).Find(&leases).Error
	return leases, err
}
