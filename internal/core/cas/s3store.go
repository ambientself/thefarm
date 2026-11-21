// Package cas implements thefarm's content-addressed blob store on S3.
// Objects are keyed cas/<algorithm>/<first two hex>/<full hex>. Any
// S3-compatible endpoint works: real S3, the AWS Emulator, Floci, MinIO.
package cas

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
)

// ErrNotFound is returned by Get for absent digests. It is core.ErrNotFound,
// the sentinel adapters match through the Store interface.
var ErrNotFound = core.ErrNotFound

// S3Store implements core.Store on an S3 bucket.
type S3Store struct {
	client *s3.Client
	up     *manager.Uploader
	bucket string
	prefix string
}

// New builds the store. Credentials, region, endpoint, and CA bundle resolve
// through the standard AWS chain (env vars, shared config); cfg.Endpoint and
// cfg.Region override when set. With cfg.CreateBucket the bucket is created
// if missing (dev/emulator convenience).
func New(ctx context.Context, cfg config.S3Config) (*S3Store, error) {
	var loadOpts []func(*awsconfig.LoadOptions) error
	if cfg.Region != "" {
		loadOpts = append(loadOpts, awsconfig.WithRegion(cfg.Region))
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
		}
		o.UsePathStyle = cfg.UsePathStyle
	})
	st := &S3Store{
		client: client,
		up:     manager.NewUploader(client),
		bucket: cfg.Bucket,
		prefix: cfg.Prefix,
	}
	if cfg.CreateBucket {
		if err := st.ensureBucket(ctx); err != nil {
			return nil, err
		}
	}
	return st, nil
}

func (s *S3Store) ensureBucket(ctx context.Context) error {
	_, err := s.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &s.bucket})
	if err == nil {
		return nil
	}
	var owned *s3types.BucketAlreadyOwnedByYou
	var exists *s3types.BucketAlreadyExists
	if errors.As(err, &owned) || errors.As(err, &exists) {
		return nil
	}
	return fmt.Errorf("create bucket %s: %w", s.bucket, err)
}

func (s *S3Store) key(d digest.Digest) string {
	hex := d.Encoded()
	return s.prefix + d.Algorithm().String() + "/" + hex[:2] + "/" + hex
}

// Put streams r into the bucket. With a known expected digest the upload goes
// straight to the final key while hashing; a mismatch at EOF surfaces as a
// read error, which makes the uploader abort (multipart) before completion —
// nothing is committed. With an unknown digest the content streams to a
// temporary key while hashing, then is server-side copied to its digest key —
// no buffering, no size cap.
func (s *S3Store) Put(ctx context.Context, r io.Reader, expected digest.Digest) (digest.Digest, int64, error) {
	if expected != "" {
		if err := expected.Validate(); err != nil {
			return "", 0, fmt.Errorf("cas put: %w", err)
		}
		vr := &verifyReader{r: r, h: expected.Algorithm().Hash(), expected: expected}
		_, err := s.up.Upload(ctx, &s3.PutObjectInput{
			Bucket: &s.bucket,
			Key:    aws.String(s.key(expected)),
			Body:   vr,
		})
		if err != nil {
			return "", 0, fmt.Errorf("cas put %s: %w", expected, err)
		}
		return expected, vr.n, nil
	}

	var rnd [16]byte
	rand.Read(rnd[:])
	tmpKey := s.prefix + "tmp/" + hex.EncodeToString(rnd[:])
	h := digest.Canonical.Hash()
	vr := &verifyReader{r: r, h: h} // no expected: hashes and counts only
	if _, err := s.up.Upload(ctx, &s3.PutObjectInput{
		Bucket: &s.bucket,
		Key:    aws.String(tmpKey),
		Body:   vr,
	}); err != nil {
		return "", 0, fmt.Errorf("cas put tmp: %w", err)
	}
	d := digest.NewDigest(digest.Canonical, h)
	_, err := s.client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:     &s.bucket,
		Key:        aws.String(s.key(d)),
		CopySource: aws.String(url.PathEscape(s.bucket + "/" + tmpKey)),
	})
	if _, derr := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: &s.bucket, Key: aws.String(tmpKey),
	}); derr != nil && err == nil {
		// Copy succeeded; a leaked tmp object is only garbage, not an error.
		err = nil
	}
	if err != nil {
		return "", 0, fmt.Errorf("cas put %s (copy from tmp): %w", d, err)
	}
	return d, vr.n, nil
}

// Get returns a seekable reader over the object, backed by ranged GETs.
// Seeking performs no I/O; the stream (re)opens lazily on Read.
func (s *S3Store) Get(ctx context.Context, d digest.Digest) (io.ReadSeekCloser, int64, error) {
	size, err := s.stat(ctx, d)
	if err != nil {
		return nil, 0, err
	}
	return &s3Seeker{ctx: ctx, store: s, key: s.key(d), size: size}, size, nil
}

// Has reports whether the digest is stored.
func (s *S3Store) Has(ctx context.Context, d digest.Digest) (bool, error) {
	_, err := s.stat(ctx, d)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Delete removes the object.
func (s *S3Store) Delete(ctx context.Context, d digest.Digest) error {
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: &s.bucket, Key: aws.String(s.key(d)),
	})
	return err
}

func (s *S3Store) stat(ctx context.Context, d digest.Digest) (int64, error) {
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &s.bucket, Key: aws.String(s.key(d)),
	})
	if err != nil {
		if isNotFound(err) {
			return 0, fmt.Errorf("%w: %s", ErrNotFound, d)
		}
		return 0, fmt.Errorf("cas stat %s: %w", d, err)
	}
	return aws.ToInt64(out.ContentLength), nil
}

func isNotFound(err error) bool {
	var nf *s3types.NotFound
	var nsk *s3types.NoSuchKey
	if errors.As(err, &nf) || errors.As(err, &nsk) {
		return true
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code := apiErr.ErrorCode()
		return code == "NotFound" || code == "NoSuchKey" || code == "404"
	}
	var respErr interface{ HTTPStatusCode() int }
	if errors.As(err, &respErr) {
		return respErr.HTTPStatusCode() == http.StatusNotFound
	}
	return false
}

// verifyReader hashes everything read through it. With an expected digest it
// turns a mismatch at EOF into a read error so the consumer (the S3 uploader)
// fails before committing; without one it only hashes and counts.
type verifyReader struct {
	r        io.Reader
	h        hash.Hash
	expected digest.Digest // "" = hash only
	n        int64
}

func (v *verifyReader) Read(p []byte) (int, error) {
	n, err := v.r.Read(p)
	if n > 0 {
		v.h.Write(p[:n])
		v.n += int64(n)
	}
	if v.expected != "" && errors.Is(err, io.EOF) {
		got := digest.NewDigest(v.expected.Algorithm(), v.h)
		if got != v.expected {
			return n, fmt.Errorf("cas: digest mismatch: got %s, want %s", got, v.expected)
		}
	}
	return n, err
}

// s3Seeker is an io.ReadSeekCloser over one object using ranged GETs, shaped
// for http.ServeContent: Seek is pure arithmetic, Read opens (or reuses) a
// stream positioned at the current offset.
type s3Seeker struct {
	ctx   context.Context
	store *S3Store
	key   string
	size  int64
	off   int64
	body  io.ReadCloser
}

func (r *s3Seeker) Read(p []byte) (int, error) {
	if r.off >= r.size {
		return 0, io.EOF
	}
	if r.body == nil {
		out, err := r.store.client.GetObject(r.ctx, &s3.GetObjectInput{
			Bucket: &r.store.bucket,
			Key:    &r.key,
			Range:  aws.String(fmt.Sprintf("bytes=%d-", r.off)),
		})
		if err != nil {
			return 0, fmt.Errorf("cas get %s @%d: %w", r.key, r.off, err)
		}
		r.body = out.Body
	}
	n, err := r.body.Read(p)
	r.off += int64(n)
	return n, err
}

func (r *s3Seeker) Seek(offset int64, whence int) (int64, error) {
	var abs int64
	switch whence {
	case io.SeekStart:
		abs = offset
	case io.SeekCurrent:
		abs = r.off + offset
	case io.SeekEnd:
		abs = r.size + offset
	default:
		return 0, fmt.Errorf("cas seek: invalid whence %d", whence)
	}
	if abs < 0 {
		return 0, fmt.Errorf("cas seek: negative offset")
	}
	if abs != r.off {
		r.discard()
		r.off = abs
	}
	return abs, nil
}

func (r *s3Seeker) Close() error {
	r.discard()
	return nil
}

func (r *s3Seeker) discard() {
	if r.body != nil {
		r.body.Close()
		r.body = nil
	}
}
