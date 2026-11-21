package cas

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/opencontainers/go-digest"
)

// MemStore is an in-memory core.Store for tests.
type MemStore struct {
	mu    sync.RWMutex
	blobs map[digest.Digest][]byte
}

// NewMem returns an empty in-memory store.
func NewMem() *MemStore {
	return &MemStore{blobs: map[digest.Digest][]byte{}}
}

// Put reads r fully, verifying against expected when set.
func (m *MemStore) Put(_ context.Context, r io.Reader, expected digest.Digest) (digest.Digest, int64, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return "", 0, err
	}
	var d digest.Digest
	if expected != "" {
		d = expected.Algorithm().FromBytes(b)
		if d != expected {
			return "", 0, fmt.Errorf("cas: digest mismatch: got %s, want %s", d, expected)
		}
	} else {
		d = digest.FromBytes(b)
	}
	m.mu.Lock()
	m.blobs[d] = b
	m.mu.Unlock()
	return d, int64(len(b)), nil
}

type nopCloser struct{ *bytes.Reader }

func (nopCloser) Close() error { return nil }

// Get returns the stored content.
func (m *MemStore) Get(_ context.Context, d digest.Digest) (io.ReadSeekCloser, int64, error) {
	m.mu.RLock()
	b, ok := m.blobs[d]
	m.mu.RUnlock()
	if !ok {
		return nil, 0, fmt.Errorf("%w: %s", ErrNotFound, d)
	}
	return nopCloser{bytes.NewReader(b)}, int64(len(b)), nil
}

// Has reports presence.
func (m *MemStore) Has(_ context.Context, d digest.Digest) (bool, error) {
	m.mu.RLock()
	_, ok := m.blobs[d]
	m.mu.RUnlock()
	return ok, nil
}

// Delete removes the content.
func (m *MemStore) Delete(_ context.Context, d digest.Digest) error {
	m.mu.Lock()
	delete(m.blobs, d)
	m.mu.Unlock()
	return nil
}
