package assets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

const MaxBytes = 10 << 20

var safeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 ._()-]{0,119}$`)
var safeFolder = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,40}(/[a-zA-Z0-9_-]{1,40}){0,3}$`)

func validName(s string) bool {
	return safeName.MatchString(s) && s != "." && s != ".." && path.Base(s) == s
}
func validFolder(s string) bool { return s == "" || safeFolder.MatchString(s) }
func inspect(data []byte) (string, bool) {
	if len(data) == 0 || len(data) > MaxBytes {
		return "", false
	}
	typ := http.DetectContentType(data)
	switch typ {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf":
		return typ, true
	}
	return "", false
}
func digest(data []byte) string      { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func objectKey(ws, id string) string { return "workspaces/" + digest([]byte(ws)) + "/" + id }

type Store struct {
	client, signer *minio.Client
	bucket         string
}

// FromEnv accepts operator-controlled endpoints only. No request may supply a URL.
func FromEnv() (*Store, error) {
	endpoint, bucket, access, secret := os.Getenv("FLENOQ_S3_ENDPOINT"), os.Getenv("FLENOQ_S3_BUCKET"), os.Getenv("FLENOQ_S3_ACCESS_KEY"), os.Getenv("FLENOQ_S3_SECRET_KEY")
	public, region := os.Getenv("FLENOQ_S3_PUBLIC_ENDPOINT"), os.Getenv("FLENOQ_S3_REGION")
	if endpoint == "" && bucket == "" && access == "" && secret == "" && public == "" && region == "" {
		return nil, nil
	}
	if endpoint == "" || bucket == "" || access == "" || secret == "" {
		return nil, errors.New("incomplete S3 configuration")
	}
	if region == "" {
		region = "us-east-1"
	}
	makeClient := func(raw string) (*minio.Client, error) {
		u, e := url.Parse(raw)
		if e != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("invalid S3 endpoint")
		}
		return minio.New(u.Host, &minio.Options{Creds: credentials.NewStaticV4(access, secret, ""), Secure: u.Scheme == "https", Region: region})
	}
	c, e := makeClient(endpoint)
	if e != nil {
		return nil, e
	}
	if public == "" {
		public = endpoint
	}
	signer, e := makeClient(public)
	if e != nil {
		return nil, e
	}
	return &Store{client: c, signer: signer, bucket: bucket}, nil
}
func (s *Store) put(ctx context.Context, key string, data []byte, typ string) error {
	_, err := s.client.PutObject(ctx, s.bucket, key, bytes.NewReader(data), int64(len(data)), minio.PutObjectOptions{ContentType: typ, DisableMultipart: true})
	return err
}
func (s *Store) remove(ctx context.Context, key string) error {
	return s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{})
}
func (s *Store) signed(ctx context.Context, key string) (string, error) {
	q := url.Values{}
	q.Set("response-content-disposition", "attachment")
	u, err := s.signer.PresignedGetObject(ctx, s.bucket, key, 5*time.Minute, q)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}
