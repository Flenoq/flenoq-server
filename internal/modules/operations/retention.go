package operations

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type policyEntry struct {
	Category      string `json:"category"`
	Days          *int   `json:"days"`
	Inherit       bool   `json:"inherit"`
	EffectiveDays *int   `json:"effective_days"`
}

func (s *Service) policies(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	ctx := r.Context()
	sys, err := s.tenantLock(ctx, r.PathValue("tenant"), true)
	if err != nil {
		failed(w)
		return
	}
	defer sys.Rollback(context.Background())
	rows, err := db.Query(ctx, "SELECT category,days,inherit FROM retention_policies ORDER BY category")
	if err != nil {
		failed(w)
		return
	}
	items := []policyEntry{}
	for rows.Next() {
		var p policyEntry
		if rows.Scan(&p.Category, &p.Days, &p.Inherit) != nil {
			rows.Close()
			failed(w)
			return
		}
		items = append(items, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		failed(w)
		return
	}
	for i := range items {
		items[i].EffectiveDays = items[i].Days
		if items[i].Inherit {
			items[i].EffectiveDays, _, err = tenantPolicy(ctx, sys, r.PathValue("tenant"), items[i].Category)
			if err != nil {
				failed(w)
				return
			}
		}
	}
	respond(w, map[string]any{"items": items})
}
func (s *Service) policy(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, actor string) {
	cat := r.PathValue("category")
	if !category(cat) {
		bad(w)
		return
	}
	var b struct {
		Days    *int `json:"days"`
		Inherit bool `json:"inherit"`
	}
	if !decode(w, r, &b) || (b.Inherit && b.Days != nil) || (b.Days != nil && (*b.Days < 1 || *b.Days > 3650)) {
		bad(w)
		return
	}
	ctx := r.Context()
	tx, err := db.Begin(ctx)
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "UPDATE retention_policies SET days=$2,inherit=$3,updated_at=now() WHERE category=$1", cat, b.Days, b.Inherit); err != nil {
		failed(w)
		return
	}
	// A changed policy invalidates unexecuted plans, including previously confirmed ones.
	if _, err = tx.Exec(ctx, "UPDATE retention_jobs SET state='cancelled',finished_at=now() WHERE category=$1 AND state IN ('preview','scheduled')", cat); err != nil || audit(ctx, tx, actor, "retention-policy-updated") != nil || tx.Commit(ctx) != nil {
		failed(w)
		return
	}
	respond(w, map[string]any{"category": cat, "days": b.Days, "inherit": b.Inherit})
}

const messageEligible = `status IN ('accepted','discarded','failed') AND NOT failure_retryable
 AND content_redacted_at IS NULL AND created_at<$1
 AND NOT EXISTS(SELECT 1 FROM delivery_jobs j WHERE j.message_id=messages.id)`

func countEligible(ctx context.Context, tx interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, cat string, cutoff time.Time) (int64, error) {
	var count int64
	q := "SELECT count(*) FROM tracking_tokens WHERE expires_at<$1"
	if cat == "message-content" {
		q = "SELECT count(*) FROM messages WHERE " + messageEligible
	}
	err := tx.QueryRow(ctx, q, cutoff).Scan(&count)
	return count, err
}

func (s *Service) preview(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, actor string) {
	cat := r.PathValue("category")
	if !category(cat) {
		bad(w)
		return
	}
	ctx := r.Context()
	sys, err := s.tenantLock(ctx, r.PathValue("tenant"), true)
	if err != nil {
		failed(w)
		return
	}
	defer sys.Rollback(context.Background())
	tx, err := db.Begin(ctx)
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	var days *int
	var inherit bool
	var revision int64
	if tx.QueryRow(ctx, "SELECT days,inherit FROM retention_policies WHERE category=$1 FOR SHARE", cat).Scan(&days, &inherit) != nil {
		failed(w)
		return
	}
	if inherit {
		days, revision, err = tenantPolicy(ctx, sys, r.PathValue("tenant"), cat)
		if err != nil {
			failed(w)
			return
		}
	}
	if days == nil {
		http.Error(w, "policy disabled", 409)
		return
	}
	var cutoff time.Time
	if tx.QueryRow(ctx, "SELECT now()-make_interval(days=>$1)", *days).Scan(&cutoff) != nil {
		failed(w)
		return
	}
	count, err := countEligible(ctx, tx, cat, cutoff)
	if err != nil {
		failed(w)
		return
	}
	var id string
	if tx.QueryRow(ctx, `INSERT INTO retention_jobs(category,cutoff,days,state,preview_count,actor_id,tenant_revision)
 VALUES($1,$2,$3,'preview',$4,$5,$6) RETURNING id`, cat, cutoff, *days, count, actor, revision).Scan(&id) != nil ||
		audit(ctx, tx, actor, "retention-previewed") != nil || tx.Commit(ctx) != nil {
		failed(w)
		return
	}
	respond(w, map[string]any{"id": id, "category": cat, "cutoff": cutoff, "count": count, "state": "preview"})
}

// Explicit confirmation is separate from preview; execution is unavailable for 24 hours.
func (s *Service) confirm(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, actor string) {
	s.transition(w, r, db, actor, true)
}
func (s *Service) cancel(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, actor string) {
	s.transition(w, r, db, actor, false)
}
func (s *Service) transition(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, actor string, confirm bool) {
	ctx := r.Context()
	tx, err := db.Begin(ctx)
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	id := r.PathValue("job")
	q := "UPDATE retention_jobs SET state='cancelled',finished_at=now() WHERE id=$1 AND state IN ('preview','scheduled')"
	action := "retention-cancelled"
	if confirm {
		q = "UPDATE retention_jobs SET state='scheduled',execute_after=now()+interval '24 hours' WHERE id=$1 AND state='preview'"
		action = "retention-confirmed"
	}
	tag, err := tx.Exec(ctx, q, id)
	if err != nil {
		bad(w)
		return
	}
	if tag.RowsAffected() != 1 {
		http.Error(w, "invalid state", 409)
		return
	}
	if audit(ctx, tx, actor, action) != nil || tx.Commit(ctx) != nil {
		failed(w)
		return
	}
	respond(w, map[string]string{"id": id, "action": action})
}

func (s *Service) execute(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, actor string) {
	ctx := r.Context()
	sys, err := s.tenantLock(ctx, r.PathValue("tenant"), true)
	if err != nil {
		failed(w)
		return
	}
	defer sys.Rollback(context.Background())
	tx, err := db.Begin(ctx)
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	id := r.PathValue("job")
	var cat string
	var cutoff time.Time
	var days int
	// Resolve the category, then lock policy before job, matching policy updates.
	if tx.QueryRow(ctx, "SELECT category FROM retention_jobs WHERE id=$1", id).Scan(&cat) != nil {
		http.Error(w, "not ready", 409)
		return
	}
	var current *int
	var inherit bool
	var revision, plannedRevision int64
	if tx.QueryRow(ctx, "SELECT days,inherit FROM retention_policies WHERE category=$1 FOR SHARE", cat).Scan(&current, &inherit) != nil {
		failed(w)
		return
	}
	if inherit {
		current, revision, err = tenantPolicy(ctx, sys, r.PathValue("tenant"), cat)
		if err != nil {
			failed(w)
			return
		}
	}
	if current == nil {
		http.Error(w, "policy changed", 409)
		return
	}
	if tx.QueryRow(ctx, `SELECT category,cutoff,days,tenant_revision FROM retention_jobs
 WHERE id=$1 AND state='scheduled' AND execute_after<=now() FOR UPDATE`, id).Scan(&cat, &cutoff, &days, &plannedRevision) != nil {
		http.Error(w, "not ready", 409)
		return
	}
	if *current != days || revision != plannedRevision {
		http.Error(w, "policy changed", 409)
		return
	}
	var affected int64
	if cat == "message-content" {
		tag, e := tx.Exec(ctx, `UPDATE messages SET recipient='',subject='',html='',text_body='',cc='{}',bcc='{}',
   reply_to='',attachments='[]',content_redacted_at=now() WHERE `+messageEligible, cutoff)
		if e != nil {
			failed(w)
			return
		}
		affected = tag.RowsAffected()
	} else if cat == "tracking" {
		tag, e := tx.Exec(ctx, "DELETE FROM tracking_tokens WHERE expires_at<$1", cutoff)
		if e != nil {
			failed(w)
			return
		}
		affected = tag.RowsAffected()
	} else {
		failed(w)
		return
	}
	if _, err = tx.Exec(ctx, "UPDATE retention_jobs SET state='completed',finished_at=now(),affected=$2 WHERE id=$1", id, affected); err != nil ||
		audit(ctx, tx, actor, "retention-executed") != nil || tx.Commit(ctx) != nil {
		failed(w)
		return
	}
	respond(w, map[string]any{"id": id, "state": "completed", "affected": affected})
}

func (s *Service) jobs(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	rows, err := db.Query(r.Context(), `SELECT id,category,cutoff,days,state,preview_count,created_at,execute_after,affected
 FROM retention_jobs ORDER BY created_at DESC,id DESC LIMIT 100`)
	if err != nil {
		failed(w)
		return
	}
	defer rows.Close()
	type job struct {
		ID           string     `json:"id"`
		Category     string     `json:"category"`
		Cutoff       time.Time  `json:"cutoff"`
		Days         int        `json:"days"`
		State        string     `json:"state"`
		Count        int64      `json:"preview_count"`
		Created      time.Time  `json:"created_at"`
		ExecuteAfter *time.Time `json:"execute_after"`
		Affected     *int64     `json:"affected"`
	}
	items := []job{}
	for rows.Next() {
		var j job
		if rows.Scan(&j.ID, &j.Category, &j.Cutoff, &j.Days, &j.State, &j.Count, &j.Created, &j.ExecuteAfter, &j.Affected) != nil {
			failed(w)
			return
		}
		items = append(items, j)
	}
	if rows.Err() != nil {
		failed(w)
		return
	}
	respond(w, map[string]any{"items": items})
}
