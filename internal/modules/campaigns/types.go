package campaigns

import (
	"errors"
	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"time"
)

var ErrInvalid = errors.New("invalid campaign")
var ErrMissing = errors.New("campaign not found")
var ErrConflict = errors.New("campaign state conflict")

type Experiment struct {
	TemplateVersionID string `json:"template_version_id"`
	SamplePercent     int    `json:"sample_percent"`
	WindowMinutes     int    `json:"window_minutes"`
	Metric            string `json:"metric"`
	MinSample         int    `json:"min_sample"`
	DelayAMinutes     int    `json:"delay_a_minutes"`
	DelayBMinutes     int    `json:"delay_b_minutes"`
}
type Definition struct {
	Name              string                       `json:"name"`
	ListID            string                       `json:"list_id"`
	SegmentID         string                       `json:"segment_id,omitempty"`
	ExcludeSegmentIDs []string                     `json:"exclude_segment_ids,omitempty"`
	TemplateVersionID string                       `json:"template_version_id"`
	ProviderID        string                       `json:"provider_id"`
	Timezone          string                       `json:"timezone"`
	ScheduledAt       *time.Time                   `json:"scheduled_at,omitempty"`
	Variables         map[string]string            `json:"variables,omitempty"`
	ContactVariables  map[string]map[string]string `json:"contact_variables,omitempty"`
	DataSourceID      string                       `json:"data_source_id,omitempty"`
	ProfileFields     map[string]string            `json:"profile_fields,omitempty"`
	Experiment        *Experiment                  `json:"experiment,omitempty"`
	WebVersion        bool                         `json:"web_version,omitempty"`
	Tracking          bool                         `json:"tracking,omitempty"`
}
type Campaign struct {
	ID           string     `json:"id"`
	Status       string     `json:"status"`
	Definition   Definition `json:"definition"`
	Winner       string     `json:"winner,omitempty"`
	WinnerReason string     `json:"winner_reason,omitempty"`
	SnapshotAt   *time.Time `json:"snapshot_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}
type Snapshot struct {
	Rules      *segmentrules.Rule  `json:"rules,omitempty"`
	Exclusions []segmentrules.Rule `json:"exclusions"`
}
