package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Timestamps are the created_at and updated_at of every resource Kayra
// persists, in its metadata: rbac's Metadata embeds them, the objects
// with no metadata of their own (catalog's ApiRegistration, Namespace,
// Subscription) embed ObjectMeta. Both fields are server-owned:
// PutObject sets them on every write, so whatever a client sends for
// either is ignored. RFC 3339, UTC.
type Timestamps struct {
	CreatedAt time.Time `json:"created_at" yaml:"created_at,omitempty"`
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at,omitempty"`
}

// ObjectMeta is the metadata of an object with none of its own:
// {"metadata": {"created_at": ..., "updated_at": ...}}. Embedded, it
// makes the object an Object; YAML needs the embedding field tagged
// `yaml:",inline"`.
type ObjectMeta struct {
	Metadata Timestamps `json:"metadata" yaml:"metadata,omitempty"`
}

// Stamps are m's timestamps.
func (m *ObjectMeta) Stamps() *Timestamps { return &m.Metadata }

// Object is any record PutObject can stamp, passed by pointer: Stamps
// are the timestamps in its metadata.
type Object interface {
	Stamps() *Timestamps
}

// Now is the clock PutObject stamps with. Tests may replace it.
var Now = func() time.Time { return time.Now().UTC() }

// PutObject writes obj at key like PutJSON, after stamping it: UpdatedAt
// is always set to Now, and CreatedAt is carried over from the record
// already stored at key, or set to Now too when there is none (a
// create). obj is updated in place, so a caller can return it as-is.
// The read and the write are not one transaction: two concurrent
// creates of the same key can each stamp their own CreatedAt, last
// write wins, the same semantics every other field of a Put has.
func PutObject(s Store, key string, obj Object) error {
	now := Now()
	ts := obj.Stamps()

	var prev ObjectMeta
	data, err := s.Get(key)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &prev); err != nil {
			return fmt.Errorf("store: unmarshal existing %s: %w", key, err)
		}
	case errors.Is(err, ErrNotFound):
	default:
		return fmt.Errorf("store: read existing %s: %w", key, err)
	}

	ts.CreatedAt = prev.Metadata.CreatedAt
	if ts.CreatedAt.IsZero() {
		ts.CreatedAt = now
	}
	ts.UpdatedAt = now
	return PutJSON(s, key, obj)
}
