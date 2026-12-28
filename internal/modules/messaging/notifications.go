package messaging

import (
	"context"
	"errors"
	"net/http"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var notificationKey = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var variableKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

type Notification struct {
	Key               string   `json:"key"`
	TemplateVersionID string   `json:"template_version_id"`
	RequiredVariables []string `json:"required_variables"`
	Enabled           bool     `json:"enabled"`
}

func validNotification(n Notification) bool {
	if !notificationKey.MatchString(n.Key) || !templateUUID(n.TemplateVersionID) || len(n.RequiredVariables) > 100 {
		return false
	}
	seen := map[string]bool{}
	for _, k := range n.RequiredVariables {
		if !variableKey.MatchString(k) || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}

func ListNotifications(ctx context.Context, db *pgxpool.Pool) ([]Notification, error) {
	rows, err := db.Query(ctx, `SELECT key,template_version_id,required_variables,enabled FROM notification_definitions ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Notification{}
	for rows.Next() {
		var n Notification
		if err = rows.Scan(&n.Key, &n.TemplateVersionID, &n.RequiredVariables, &n.Enabled); err != nil {
			return nil, err
		}
		items = append(items, n)
	}
	return items, rows.Err()
}
func GetNotification(ctx context.Context, db *pgxpool.Pool, key string) (Notification, error) {
	var n Notification
	if !notificationKey.MatchString(key) {
		return n, ErrTemplateNotFound
	}
	err := db.QueryRow(ctx, `SELECT key,template_version_id,required_variables,enabled FROM notification_definitions WHERE key=$1`, key).Scan(&n.Key, &n.TemplateVersionID, &n.RequiredVariables, &n.Enabled)
	return n, err
}
func SaveNotification(ctx context.Context, db *pgxpool.Pool, n Notification) error {
	if n.RequiredVariables == nil {
		n.RequiredVariables = []string{}
	}
	if !validNotification(n) {
		return ErrTemplateInvalid
	}
	var key string
	err := db.QueryRow(ctx, `INSERT INTO notification_definitions(key,template_version_id,required_variables,enabled)
 SELECT $1,id,$3,$4 FROM template_versions WHERE id=$2
 ON CONFLICT(key) DO UPDATE SET template_version_id=EXCLUDED.template_version_id,required_variables=EXCLUDED.required_variables,enabled=EXCLUDED.enabled,updated_at=now()
 RETURNING key`, n.Key, n.TemplateVersionID, n.RequiredVariables, n.Enabled).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrTemplateNotFound
	}
	return err
}
func (s *Service) listNotifications(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, err := ListNotifications(r.Context(), db)
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
func (s *Service) getNotification(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, err := GetNotification(r.Context(), db, r.PathValue("notification"))
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrTemplateNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
func (s *Service) putNotification(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var b struct {
		TemplateVersionID string   `json:"template_version_id"`
		RequiredVariables []string `json:"required_variables"`
		Enabled           *bool    `json:"enabled"`
	}
	if !decode(w, r, &b) {
		return
	}
	n := Notification{Key: r.PathValue("notification"), TemplateVersionID: b.TemplateVersionID, RequiredVariables: b.RequiredVariables, Enabled: true}
	if b.Enabled != nil {
		n.Enabled = *b.Enabled
	}
	if n.RequiredVariables == nil {
		n.RequiredVariables = []string{}
	}
	err := SaveNotification(r.Context(), db, n)
	if errors.Is(err, ErrTemplateInvalid) || errors.Is(err, ErrTemplateNotFound) {
		http.Error(w, "invalid notification or template version", 400)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, n)
}

func resolveNotification(ctx context.Context, db QueryRower, key string, vars map[string]string) (string, error) {
	if !notificationKey.MatchString(key) {
		return "", ErrTemplateInvalid
	}
	var version string
	var required []string
	err := db.QueryRow(ctx, `SELECT template_version_id,required_variables FROM notification_definitions WHERE key=$1 AND enabled`, key).Scan(&version, &required)
	if err != nil {
		return "", ErrTemplateInvalid
	}
	for _, k := range required {
		if _, ok := vars[k]; !ok {
			return "", ErrTemplateInvalid
		}
	}
	return version, nil
}
