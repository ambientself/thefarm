package cas

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/config"
)

// s3TestStore returns a store backed by whatever S3 endpoint the standard AWS
// env points at (AWS Emulator, Floci, MinIO). Skips when none is configured:
// run `make emulator` and eval `make -s emulator-env` first.
func s3TestStore(t *testing.T) *S3Store {
	t.Helper()
	if os.Getenv("AWS_ENDPOINT_URL") == "" {
		t.Skip("AWS_ENDPOINT_URL not set; start a local S3 emulator (make emulator) to run CAS tests")
	}
	st, err := New(context.Background(), config.S3Config{
		Bucket:       "thefarm-test",
		Region:       "us-east-1",
		UsePathStyle: true,
		CreateBucket: true,
		Prefix:       "cas/",
	})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	return st
}

func testStores(t *testing.T) map[string]interface {
	Put(ctx context.Context, r io.Reader, expected digest.Digest) (digest.Digest, int64, error)
	Get(ctx context.Context, d digest.Digest) (io.ReadSeekCloser, int64, error)
	Has(ctx context.Context, d digest.Digest) (bool, error)
	Delete(ctx context.Context, d digest.Digest) error
} {
	stores := map[string]interface {
		Put(ctx context.Context, r io.Reader, expected digest.Digest) (digest.Digest, int64, error)
		Get(ctx context.Context, d digest.Digest) (io.ReadSeekCloser, int64, error)
		Has(ctx context.Context, d digest.Digest) (bool, error)
		Delete(ctx context.Context, d digest.Digest) error
	}{"mem": NewMem()}
	if os.Getenv("AWS_ENDPOINT_URL") != "" {
		stores["s3"] = s3TestStore(t)
	}
	return stores
}

func TestPutGetRoundtrip(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			content := []byte("hello from the farm")
			want := digest.FromBytes(content)

			d, n, err := st.Put(ctx, bytes.NewReader(content), want)
			if err != nil {
				t.Fatalf("put: %v", err)
			}
			if d != want || n != int64(len(content)) {
				t.Fatalf("put returned %s/%d, want %s/%d", d, n, want, len(content))
			}
			if ok, err := st.Has(ctx, want); err != nil || !ok {
				t.Fatalf("has = %v, %v", ok, err)
			}
			rc, size, err := st.Get(ctx, want)
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			defer rc.Close()
			if size != int64(len(content)) {
				t.Fatalf("size = %d, want %d", size, len(content))
			}
			got, err := io.ReadAll(rc)
			if err != nil || !bytes.Equal(got, content) {
				t.Fatalf("read back %q, %v", got, err)
			}
		})
	}
}

func TestPutUnknownDigest(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			content := []byte(`{"a-manifest": true}`)
			d, _, err := st.Put(ctx, bytes.NewReader(content), "")
			if err != nil {
				t.Fatalf("put: %v", err)
			}
			if d != digest.FromBytes(content) {
				t.Fatalf("computed digest %s mismatch", d)
			}
		})
	}
}

func TestPutMismatchCommitsNothing(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			wrong := digest.FromString("something else entirely")
			_, _, err := st.Put(ctx, strings.NewReader("actual content"), wrong)
			if err == nil {
				t.Fatal("expected digest mismatch error")
			}
			if ok, _ := st.Has(ctx, wrong); ok {
				t.Fatal("mismatched content must not be committed")
			}
		})
	}
}

func TestGetMissing(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			_, _, err := st.Get(context.Background(), digest.FromString("never stored"))
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("err = %v, want ErrNotFound", err)
			}
		})
	}
}

func TestSeekAndRange(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			content := make([]byte, 100_000)
			rand.Read(content)
			d := digest.FromBytes(content)
			if _, _, err := st.Put(ctx, bytes.NewReader(content), d); err != nil {
				t.Fatalf("put: %v", err)
			}
			rc, size, err := st.Get(ctx, d)
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			defer rc.Close()

			// http.ServeContent's dance: seek end, then start, then offset.
			if end, err := rc.Seek(0, io.SeekEnd); err != nil || end != size {
				t.Fatalf("seek end = %d, %v", end, err)
			}
			if _, err := rc.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			const off = 90_000
			if _, err := rc.Seek(off, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			tail, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("read tail: %v", err)
			}
			if !bytes.Equal(tail, content[off:]) {
				t.Fatalf("tail mismatch: got %d bytes", len(tail))
			}
		})
	}
}

func TestConcurrentPutSameDigest(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			content := make([]byte, 50_000)
			rand.Read(content)
			d := digest.FromBytes(content)
			var wg sync.WaitGroup
			errs := make([]error, 8)
			for i := range errs {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					_, _, errs[i] = st.Put(ctx, bytes.NewReader(content), d)
				}(i)
			}
			wg.Wait()
			for i, err := range errs {
				if err != nil {
					t.Fatalf("put %d: %v", i, err)
				}
			}
			if ok, _ := st.Has(ctx, d); !ok {
				t.Fatal("content missing after concurrent puts")
			}
		})
	}
}

func TestDelete(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			content := []byte("short-lived")
			d := digest.FromBytes(content)
			if _, _, err := st.Put(ctx, bytes.NewReader(content), d); err != nil {
				t.Fatal(err)
			}
			if err := st.Delete(ctx, d); err != nil {
				t.Fatalf("delete: %v", err)
			}
			if ok, _ := st.Has(ctx, d); ok {
				t.Fatal("still present after delete")
			}
		})
	}
}
