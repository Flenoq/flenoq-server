package messaging

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/templates"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// References are intentionally explicit and immutable. Blocks cannot reference blocks.
var blockRef = regexp.MustCompile(`<flenoq-block name="([a-z][a-z0-9_-]{0,63})" version="([1-9][0-9]{0,8})"\s*/>`)

type TemplateBlock struct {
	Key       string    `json:"key"`
	Version   int       `json:"version"`
	MJML      string    `json:"mjml,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func GetBlock(ctx context.Context, db *pgxpool.Pool, key string, version int) (TemplateBlock, error) {
	var b TemplateBlock
	if !notificationKey.MatchString(key) || version < 0 {
		return b, ErrTemplateNotFound
	}
	err := db.QueryRow(ctx, `SELECT key,version,mjml,created_at FROM template_block_versions
 WHERE key=$1 AND ($2::integer=0 OR version=$2) ORDER BY version DESC LIMIT 1`, key, version).Scan(&b.Key, &b.Version, &b.MJML, &b.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, ErrTemplateNotFound
	}
	return b, err
}
func ListBlocks(ctx context.Context, db *pgxpool.Pool) ([]TemplateBlock, error) {
	rows, err := db.Query(ctx, `SELECT DISTINCT ON(key) key,version,created_at FROM template_block_versions ORDER BY key,version DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TemplateBlock{}
	for rows.Next() {
		var b TemplateBlock
		if err = rows.Scan(&b.Key, &b.Version, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
func SaveBlock(ctx context.Context, db *pgxpool.Pool, key, source string) (TemplateBlock, error) {
	var out TemplateBlock
	if !notificationKey.MatchString(key) || strings.TrimSpace(source) == "" || len(source) > 128<<10 ||
		strings.Contains(strings.ToLower(source), "flenoq-block") || !templates.ValidMJMLTemplate(source) {
		return out, ErrTemplateInvalid
	}
	// A block is a body fragment, not a document. The compiler rejects includes.
	if _, err := templates.CompileMJML(ctx, "<mjml><mj-body>"+templates.ValidationSource(source)+"</mj-body></mjml>"); err != nil {
		return out, ErrTemplateInvalid
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,95813))", key); err != nil {
		return out, err
	}
	err = tx.QueryRow(ctx, `SELECT key,version,mjml,created_at FROM template_block_versions WHERE key=$1 ORDER BY version DESC LIMIT 1`, key).Scan(&out.Key, &out.Version, &out.MJML, &out.CreatedAt)
	if err == nil && out.MJML == source {
		return out, tx.Commit(ctx)
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}
	version := out.Version + 1
	err = tx.QueryRow(ctx, `INSERT INTO template_block_versions(key,version,mjml) VALUES($1,$2,$3)
 RETURNING key,version,mjml,created_at`, key, version, source).Scan(&out.Key, &out.Version, &out.MJML, &out.CreatedAt)
	if err != nil {
		return out, err
	}
	return out, tx.Commit(ctx)
}
func expandBlocks(ctx context.Context, db *pgxpool.Pool, source string) (string, error) {
	matches := blockRef.FindAllStringSubmatchIndex(source, -1)
	if len(matches) > 30 {
		return "", ErrTemplateInvalid
	}
	var out strings.Builder
	pos := 0
	for _, m := range matches {
		out.WriteString(source[pos:m[0]])
		version, err := strconv.Atoi(source[m[4]:m[5]])
		if err != nil {
			return "", ErrTemplateInvalid
		}
		b, err := GetBlock(ctx, db, source[m[2]:m[3]], version)
		if err != nil {
			return "", ErrTemplateInvalid
		}
		out.WriteString(b.MJML)
		if out.Len() > templates.MaxMJMLSize {
			return "", ErrTemplateInvalid
		}
		pos = m[1]
	}
	out.WriteString(source[pos:])
	result := out.String()
	if len(result) > templates.MaxMJMLSize || strings.Contains(strings.ToLower(result), "flenoq-block") {
		return "", ErrTemplateInvalid
	}
	return result, nil
}
func (s *Service) listBlocks(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, err := ListBlocks(r.Context(), db)
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
func (s *Service) getBlock(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	v := 0
	if raw := r.URL.Query().Get("version"); raw != "" {
		n, e := strconv.Atoi(raw)
		if e != nil || n < 1 || n > 999999999 {
			http.Error(w, "invalid version", 400)
			return
		}
		v = n
	}
	out, err := GetBlock(r.Context(), db, r.PathValue("block"), v)
	if errors.Is(err, ErrTemplateNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
func (s *Service) putBlock(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var b struct {
		MJML string `json:"mjml"`
	}
	if !decode(w, r, &b) {
		return
	}
	out, err := SaveBlock(r.Context(), db, r.PathValue("block"), b.MJML)
	if errors.Is(err, ErrTemplateInvalid) {
		http.Error(w, "invalid MJML block", 400)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
