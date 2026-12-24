package db

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Task is a row in the task registry (1:1 with an exploration).
type Task struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"` // optional task name; empty=unnamed
	CategoryID    *int64     `json:"category_id,omitempty"`
	CategoryName  string     `json:"category_name,omitempty"`
	Pinned        bool       `json:"pinned"`
	PinnedAt      *time.Time `json:"pinned_at,omitempty"`
	Description   string     `json:"description"`
	Goal          string     `json:"goal"`
	ExplorationID int64      `json:"exploration_id"`
	Status        string     `json:"status"`
	Paused        bool       `json:"paused"`
	Queued        bool       `json:"queued"`
	QueuedAt      *time.Time `json:"queued_at,omitempty"`
	QueueMode     string     `json:"queue_mode,omitempty"`
	LLMProfileID  *int64     `json:"llm_profile_id,omitempty"`
	// Task-level ordered LLM chain. LLMProfileID remains the compatibility alias
	// for ActiveLLMProfileID while older API clients still send one profile id.
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ReadyLLMProfileIDs []int64 `json:"-"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string  `json:"llm_failover_reason,omitempty"`
	// LLMRotate: per-intent chain-head rotation switch (#85); false = classic
	// ordered failover from the active head.
	LLMRotate     bool       `json:"llm_rotate"`
	SourceTaskIDs []int64    `json:"source_task_ids,omitempty"`
	CompanyIDs    []int64    `json:"company_ids,omitempty"`
	ParentRef     string     `json:"parent_ref,omitempty"` // parent task id (recorded by orchestration spawn; empty=top level)
	CreatedAt     time.Time  `json:"created_at"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"` // when it entered a terminal state (done/failed/timeout); nil for non-terminal
	// Task-level timeout (see the task-level timeout and wrap-up design doc).
	TimeoutSeconds int        `json:"timeout_seconds"`        // 0=no time limit
	FirstRunAt     *time.Time `json:"first_run_at,omitempty"` // when it first actually started running (not created_at); nil=not yet run
	DeadlineAt     *time.Time `json:"deadline_at,omitempty"`  // = first_run_at + timeout_seconds, shifted forward by paused intervals on resume; nil=unlimited or not yet run
	// planner heartbeat trigger interval (seconds): when this much time has passed since the
	// last plan round ended / the task started, with no trigger in between → trigger a round.
	// Floor = default = 300 (5min); anything lower is raised to 300 (normalized in CreateTask). See docs/planner-trigger-impl-plan.md
	PlanHeartbeatSeconds int `json:"plan_heartbeat_seconds"`
	// PlanQuietMode gates the planner quiet-mode (#86): edge-triggered rounds
	// are skipped while work is in flight and the open-goal set is unchanged.
	PlanQuietMode bool `json:"plan_quiet_mode"`
	// TargetGate is the per-task opt-in of the approval gate for asset targets.
	// false (default) = no gate, behaviour unchanged.
	TargetGate bool `json:"target_gate"`
	// Turbo is the per-task Turbo mode: while it is on, the approval requests of
	// the task are accepted automatically and recorded as decided by Turbo. It
	// is separate from TargetGate: the gate stays on and block rules still
	// refuse. false (default) = every request waits for an operator.
	Turbo bool `json:"turbo"`
	// CoverageEnabled is the master switch of the "asset coverage" feature (default true). When false:
	// do not compute/show test coverage, do not auto-accumulate task_scope (source=auto), do not open
	// add_task_scope/list_untested_assets to the agent, and do not inject the coverage block into the
	// situation view (the scope field is still kept). company associations (task_scope kind=company)
	// are unrelated to this switch and never affected. See db/task_scope.go.
	CoverageEnabled bool `json:"coverage_enabled"`
	// TaskMode selects existential goal completion ("goal", default) vs
	// Active-SLAM exhaustive frontier coverage ("coverage").
	TaskMode            string   `json:"task_mode"`
	CoverageProfile     string   `json:"coverage_profile,omitempty"`
	CoverageRiskClasses []string `json:"coverage_risk_classes,omitempty"`
}

// TaskDeleteResult reports optional related-data cleanup performed in the same
// transaction as the task/exploration delete.
type TaskDeleteResult struct {
	AssetsDeleted     int64
	AssetsDetached    int64
	FindingsDeleted   int64
	LLMRecordsDeleted int64
}

// TaskDeletePreparation is produced inside the PostgreSQL deletion transaction
// after asset and anchor writers have been excluded. Prepare callbacks may use
// TrafficHosts to stage an external traffic deletion before PostgreSQL commits.
type TaskDeletePreparation struct {
	ExplorationID int64
	TrafficHosts  []string
}

// IsTerminal reports whether a task status is a terminal (finished) state.
// Single source of truth, replacing the scattered hard-coded done/failed checks.
func IsTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

// CreateTask creates an exploration + task in one transaction and returns the task.
// timeoutSeconds is the task-level wall-clock budget (0 = no limit); deadline_at is
// stamped later at first real run (see engine), not here.
// MinPlanHeartbeatSeconds is the floor of the planner heartbeat interval = default = 10min.
// Anything below it (including a missing 0 / negative / misconfigured small value) is
// raised to 10min, to avoid hammering the planner.
const MinPlanHeartbeatSeconds = 600

// MaxTaskSourceCount bounds the amount of live inherited context one task can
// pull into every planner/main-agent prompt. Inheritance is intentionally direct
// only; keeping the fan-in bounded also prevents a single create request from
// multiplying graph and asset-context queries without limit.
const MaxTaskSourceCount = 8

// MaxTaskCompanyCount bounds the number of company asset scopes attached to a
// task. Company scopes are prompt context, and their currently attributed
// assets are snapshotted into the task at creation time.
const MaxTaskCompanyCount = 32

const taskCompanyAssetSource = "company"

var (
	ErrTaskCompanyIDsInvalid = errors.New("invalid task company ids")
	ErrTaskCompanyNotFound   = errors.New("task company not found")
)

// NormalizeTaskCompanyIDs validates IDs and removes duplicates while retaining
// the user's first-seen order.
func NormalizeTaskCompanyIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[int64]struct{}, min(len(ids), MaxTaskCompanyCount))
	normalized := make([]int64, 0, min(len(ids), MaxTaskCompanyCount))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: company id must be positive", ErrTaskCompanyIDsInvalid)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		if len(normalized) > MaxTaskCompanyCount {
			return nil, fmt.Errorf("%w: got more than %d unique companies", ErrTaskCompanyIDsInvalid, MaxTaskCompanyCount)
		}
	}
	return normalized, nil
}

func normalizeHeartbeat(sec int) int {
	if sec < MinPlanHeartbeatSeconds {
		return MinPlanHeartbeatSeconds
	}
	return sec
}

func (d *DB) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return d.CreateTaskWithOptions(description, goal, TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

// TaskCreateOptions contains the task data that must be committed atomically
// with the task/exploration row.
type TaskCreateOptions struct {
	Name                 string // optional task name; empty=unnamed
	CategoryID           *int64
	SourceTaskIDs        []int64
	CompanyIDs           []int64
	LLMProfileIDs        []int64
	TimeoutSeconds       int
	PlanHeartbeatSeconds int
	// PlanQuietMode is the per-task quiet-mode switch; nil = default on (#86).
	PlanQuietMode *bool
	// CoverageEnabled is the "asset coverage" feature switch; nil=default on (true), letting
	// creation paths that do not care about the switch (orchestration spawn, old API) keep the
	// original behavior. Only web task creation can explicitly pass false to turn it off.
	CoverageEnabled *bool
	// TaskMode selects "goal" (default) or "coverage" (Active-SLAM frontier gating).
	TaskMode            string
	CoverageProfile     string
	CoverageRiskClasses []string
	// InterceptRules are task-level asset interception rules, written into task_intercept_rules in the same transaction as the task at creation.
	InterceptRules []TaskInterceptRuleInput
	// LLMRotate enables per-intent round-robin rotation of the task's LLM chain
	// heads (#85): each claimed worker intent runs on the next profile in the
	// chain instead of the single active head. nil = off (default), preserving
	// the ordered-failover semantics.
	LLMRotate *bool
	// TargetGate controls the approval gate for asset targets. When nil, it
	// defaults ON for any task with a scope (CompanyIDs or InterceptRules) and
	// OFF for unscoped tasks; pass an explicit false pointer to opt out.
	TargetGate *bool
	// Turbo starts the task in Turbo mode. It is explicit: false (default)
	// leaves every approval request to an operator. TurboChangedBy and
	// TurboClientIP name who asked for it, for the task activity.
	Turbo          bool
	TurboChangedBy string
	TurboClientIP  string
	// CompanyScopeByAgent marks CompanyIDs supplied by an LLM orchestration tool
	// (spawn_task) rather than an authenticated operator. The link is inserted
	// approved_by_operator=false (coverage-only), except for a company whose
	// whole scope inventory the operator approved AND to which the calling
	// task itself holds an operator-approved link (CompanyScopeCallerID): that
	// standing consent is inherited, so chat-spawned tasks stop starting with
	// an empty allowlist against companies the operator configured (#830)
	// while the caller boundary keeps the agent from self-widening reach
	// (#841).
	CompanyScopeByAgent bool
	// CompanyScopeCallerID is the id of the task running spawn_task when
	// CompanyScopeByAgent is set (0 = no task caller: chat session or direct
	// API use). Standing company consent is inherited only for companies the
	// caller task itself holds operator-approved links to; with no task caller
	// nothing is auto-approved (#841, review 6154399166).
	CompanyScopeCallerID int64
	// AutoBindVaultScope creates the initial task_auth_policies row in the same
	// transaction as the task. VaultPolicyActor records the authenticated user
	// who requested it; both must be set together.
	AutoBindVaultScope *bool
	VaultPolicyActor   int64
	// CreateRequest attaches an idempotent task-creation record in the same
	// transaction as the task and initial policy.
	CreateRequest *TaskCreateRequest
}

// TaskCreateRequest is the durable unique scope for one creation intent. Only
// a SHA-256 digest of the request is stored, never the request body.
type TaskCreateRequest struct {
	UserID          int64
	Scope           string
	RequestID       string
	Digest          []byte
	SeedFirstIntent bool
}

// RecoverableTaskCreateLaunch identifies a committed idempotent task creation
// whose post-commit launcher has not yet been marked launched.
type RecoverableTaskCreateLaunch struct {
	Req             TaskCreateRequest
	TaskID          int64
	LaunchState     string
	SeedFirstIntent bool
}

type TaskCreateResult struct {
	Task          *Task
	TaskID        int64
	Replayed      bool
	LaunchPending bool
}

var ErrTaskCreateConflict = errors.New("task create idempotency conflict")

// ErrTaskLaunchUnconfirmed means the task exists, but there is no durable
// evidence that the scheduler received it. It is not safe to submit it again.
var ErrTaskLaunchUnconfirmed = errors.New("task launch unconfirmed")

const TaskCreateRequestTTL = 24 * time.Hour

// taskCreateHook is a package test seam for exercising failure after partial
// writes. Production code leaves it nil.
var taskCreateHook = func(string) error { return nil }

func runTaskCreateHook(stage string) error {
	if taskCreateHook == nil {
		return nil
	}
	return taskCreateHook(stage)
}

// CreateTaskWithOptions creates an exploration, task, direct source relations,
// and the ordered task LLM chain in one transaction.
func (d *DB) CreateTaskWithOptions(description, goal string, opts TaskCreateOptions) (*Task, error) {
	res, err := d.createTaskWithOptions(description, goal, opts)
	if err != nil {
		return nil, err
	}
	return res.Task, nil
}

// CreateTaskIdempotent creates the task, initial policy, and durable request
// record atomically. Concurrent duplicates converge on the winning task.
func (d *DB) CreateTaskIdempotent(description, goal string, opts TaskCreateOptions) (TaskCreateResult, error) {
	req := opts.CreateRequest
	if req == nil || req.UserID <= 0 || strings.TrimSpace(req.Scope) == "" || strings.TrimSpace(req.RequestID) == "" || len(req.Digest) == 0 {
		return TaskCreateResult{}, errors.New("task create idempotency fields are required")
	}
	_, _ = d.Exec(`DELETE FROM task_create_requests WHERE created_at < now()-interval '24 hours'`)
	res, err := d.createTaskWithOptions(description, goal, opts)
	if err == nil {
		return res, nil
	}
	if errors.Is(err, ErrTaskCreateConflict) {
		return TaskCreateResult{}, err
	}
	if existing, lookupErr := d.lookupTaskCreateRequest(req); lookupErr != nil {
		if errors.Is(lookupErr, ErrTaskCreateConflict) {
			return TaskCreateResult{}, lookupErr
		}
	} else if existing != nil {
		return *existing, nil
	}
	return TaskCreateResult{}, err
}

func (d *DB) lookupTaskCreateRequest(req *TaskCreateRequest) (*TaskCreateResult, error) {
	var digest []byte
	var taskID int64
	var launchState string
	var withinTTL bool
	err := d.QueryRow(`SELECT digest,task_id,launch_state,
 created_at >= clock_timestamp() - ($4 * interval '1 second')
 FROM task_create_requests
 WHERE user_id=$1 AND scope=$2 AND request_id=$3`,
		req.UserID, req.Scope, req.RequestID, int64(TaskCreateRequestTTL/time.Second)).Scan(&digest, &taskID, &launchState, &withinTTL)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(digest, req.Digest) {
		return nil, ErrTaskCreateConflict
	}
	if !withinTTL {
		return nil, nil
	}
	task, err := d.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	if task == nil {
		return nil, sql.ErrNoRows
	}
	return &TaskCreateResult{Task: task, TaskID: taskID, Replayed: true, LaunchPending: launchState != "launched"}, nil
}

// TaskCreateLaunchState returns the durable launch state of an idempotent
// creation record, along with whether any active lease has expired per DB time.
func (d *DB) TaskCreateLaunchState(req *TaskCreateRequest) (int64, string, error) {
	var taskID int64
	var state string
	err := d.QueryRow(`SELECT task_id,launch_state FROM task_create_requests
 WHERE user_id=$1 AND scope=$2 AND request_id=$3`, req.UserID, req.Scope, req.RequestID).Scan(&taskID, &state)
	return taskID, state, err
}

// TaskCreateLaunchStatus reports the durable launch state and whether an active
// launching lease has expired according to PostgreSQL clock_timestamp().
func (d *DB) TaskCreateLaunchStatus(req *TaskCreateRequest) (taskID int64, state string, leaseExpired bool, err error) {
	err = d.QueryRow(`SELECT task_id,launch_state,
 (launch_lease_until IS NULL OR launch_lease_until <= clock_timestamp())
 FROM task_create_requests
 WHERE user_id=$1 AND scope=$2 AND request_id=$3`, req.UserID, req.Scope, req.RequestID).Scan(&taskID, &state, &leaseExpired)
	return
}

// TaskLaunchAcceptResult describes the outcome of a fenced pre-dispatch or
// dispatch-acceptance check for one task creation intent.
type TaskLaunchAcceptResult struct {
	Accepted          bool
	AlreadyDispatched bool
	StaleClaim        bool
	AlreadyLaunched   bool
}

// ClaimTaskCreateLaunch atomically claims a pending or DB-lease-expired
// launching idempotency record for the caller's server instance and returns a
// monotonic fencing attempt number. A different launch_owner NEVER preempts an
// active unexpired lease.
func (d *DB) ClaimTaskCreateLaunch(req *TaskCreateRequest, taskID int64, owner string, lease time.Duration) (claimed bool, state string, attempt int64, err error) {
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	leaseMs := lease.Milliseconds()
	if leaseMs <= 0 {
		leaseMs = 1
	}
	tx, err := d.Begin()
	if err != nil {
		return false, "", 0, err
	}
	defer tx.Rollback()
	var rowTaskID int64
	var curState string
	var leaseExpired bool
	var curAttempt int64
	err = tx.QueryRow(`SELECT task_id,launch_state,
 (launch_lease_until IS NULL OR launch_lease_until <= clock_timestamp()),
 launch_attempt
 FROM task_create_requests
 WHERE user_id=$1 AND scope=$2 AND request_id=$3 FOR UPDATE`,
		req.UserID, req.Scope, req.RequestID).Scan(&rowTaskID, &curState, &leaseExpired, &curAttempt)
	if err != nil {
		return false, "", 0, err
	}
	if rowTaskID != taskID {
		return false, curState, curAttempt, fmt.Errorf("idempotency record task mismatch: %d != %d", rowTaskID, taskID)
	}
	if curState == "launched" {
		return false, "launched", curAttempt, nil
	}
	if curState == "unconfirmed" {
		// A later admission may have supplied the missing evidence. Only
		// reconcile the receipt here, never acquire a new execution claim.
		res, err := tx.Exec(`UPDATE task_create_requests r
 SET launch_state='launched', launched_at=clock_timestamp()
 FROM tasks t WHERE r.task_id=t.id AND t.id=$1 AND r.user_id=$2
 AND r.scope=$3 AND r.request_id=$4 AND r.launch_state='unconfirmed'
 AND `+taskLaunchConfirmedSQL, taskID, req.UserID, req.Scope, req.RequestID)
		if err != nil {
			return false, curState, curAttempt, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, curState, curAttempt, err
		}
		if n == 0 {
			return false, curState, curAttempt, ErrTaskLaunchUnconfirmed
		}
		return false, "launched", curAttempt, tx.Commit()
	}
	canClaim := curState == "pending" || (curState == "launching" && leaseExpired)
	if !canClaim {
		return false, curState, curAttempt, nil
	}
	var newAttempt int64
	if err := tx.QueryRow(`UPDATE task_create_requests
 SET launch_state='launching',
     launch_claimed_at=clock_timestamp(),
     launch_lease_until=clock_timestamp() + ($6 * interval '1 millisecond'),
     launch_owner=$5,
     launch_attempt=launch_attempt+1
 WHERE user_id=$1 AND scope=$2 AND request_id=$3 AND task_id=$4
 RETURNING launch_attempt`,
		req.UserID, req.Scope, req.RequestID, taskID, owner, leaseMs).Scan(&newAttempt); err != nil {
		return false, curState, curAttempt, err
	}
	if err := tx.Commit(); err != nil {
		return false, curState, curAttempt, err
	}
	return true, "launching", newAttempt, nil
}

// RenewTaskCreateLaunchClaim extends an active claim's DB-clock lease only when
// the caller still holds the current owner+attempt and the lease has not expired.
func (d *DB) RenewTaskCreateLaunchClaim(req *TaskCreateRequest, taskID int64, owner string, attempt int64, lease time.Duration) (bool, error) {
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	leaseMs := lease.Milliseconds()
	if leaseMs <= 0 {
		leaseMs = 1
	}
	res, err := d.Exec(`UPDATE task_create_requests
 SET launch_lease_until=clock_timestamp() + ($7 * interval '1 millisecond')
 WHERE user_id=$1 AND scope=$2 AND request_id=$3 AND task_id=$4
   AND launch_state='launching' AND launch_owner=$5 AND launch_attempt=$6
   AND launch_lease_until > clock_timestamp()`,
		req.UserID, req.Scope, req.RequestID, taskID, owner, attempt, leaseMs)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReleaseTaskCreateLaunchClaim returns a claimed record to pending only when
// the caller still owns the matching (owner, attempt) claim.
func (d *DB) ReleaseTaskCreateLaunchClaim(req *TaskCreateRequest, taskID int64, owner string, attempt int64) (bool, error) {
	res, err := d.Exec(`UPDATE task_create_requests
 SET launch_state='pending',launch_claimed_at=NULL,launch_lease_until=NULL,launch_owner=NULL
 WHERE user_id=$1 AND scope=$2 AND request_id=$3 AND task_id=$4
   AND launch_state='launching' AND launch_owner=$5 AND launch_attempt=$6`,
		req.UserID, req.Scope, req.RequestID, taskID, owner, attempt)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Queuing or starting the task proves admission even if the process failed
// before saving its receipt. A dispatch row alone only reserves an intent.
const taskLaunchConfirmedSQL = `(t.queued OR t.first_run_at IS NOT NULL OR t.status='running'
 OR EXISTS (SELECT 1 FROM task_launch_dispatches d
            WHERE d.task_id=t.id AND d.confirmed_at IS NOT NULL))`

// ConfirmTaskDispatch records a successful return from the consumer. Only the
// owner of this exact reservation and current attempt may acknowledge it.
func (d *DB) ConfirmTaskDispatch(req *TaskCreateRequest, taskID int64, owner string, attempt int64) (bool, error) {
	res, err := d.Exec(`UPDATE task_launch_dispatches d
 SET confirmed_at=COALESCE(d.confirmed_at,clock_timestamp())
 WHERE d.user_id=$1 AND d.scope=$2 AND d.request_id=$3 AND d.task_id=$4
   AND d.launch_owner=$5 AND d.launch_attempt=$6
   AND EXISTS (SELECT 1 FROM task_create_requests r
      WHERE r.user_id=d.user_id AND r.scope=d.scope AND r.request_id=d.request_id
        AND r.task_id=d.task_id AND r.launch_state='launching'
        AND r.launch_owner=$5 AND r.launch_attempt=$6 FOR SHARE)`,
		req.UserID, req.Scope, req.RequestID, taskID, owner, attempt)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// MarkTaskCreateLaunched checks the evidence and finalizes the matching
// claim in a single statement. Missing evidence cannot release a reservation.
func (d *DB) MarkTaskCreateLaunched(req *TaskCreateRequest, taskID int64, owner string, attempt int64) (bool, error) {
	var state string
	err := d.QueryRow(`UPDATE task_create_requests r
 SET launch_state=CASE WHEN proof.confirmed THEN 'launched' ELSE 'unconfirmed' END,
     launched_at=CASE WHEN proof.confirmed THEN clock_timestamp() END,
     launch_lease_until=NULL
 FROM (SELECT t.id, `+taskLaunchConfirmedSQL+` AS confirmed FROM tasks t WHERE t.id=$4) proof
 WHERE r.user_id=$1 AND r.scope=$2 AND r.request_id=$3 AND r.task_id=proof.id
   AND r.launch_state='launching' AND r.launch_owner=$5 AND r.launch_attempt=$6
 RETURNING r.launch_state`,
		req.UserID, req.Scope, req.RequestID, taskID, owner, attempt).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if state == "unconfirmed" {
		return false, ErrTaskLaunchUnconfirmed
	}
	return true, nil
}

// An existing reservation blocks another dispatch, even while its outcome
// is unknown. This is deliberately broader than taskLaunchConfirmedSQL.
func taskLaunchBlockedTx(tx *sql.Tx, taskID int64) (bool, error) {
	var bootstrapped bool
	err := tx.QueryRow(`SELECT
  t.status <> 'created'
  OR t.queued
  OR t.deleted_at IS NOT NULL
  OR t.archived_at IS NOT NULL
  OR EXISTS(SELECT 1 FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND NOT (n.kind='fact' AND n.state='origin'))
  OR EXISTS(SELECT 1 FROM activity a WHERE a.exploration_id=t.exploration_id AND a.worker IN ('planner','worker'))
  OR EXISTS(SELECT 1 FROM task_launch_dispatches d WHERE d.task_id=t.id)
 FROM tasks t WHERE t.id=$1`, taskID).Scan(&bootstrapped)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return bootstrapped, err
}

// VerifyTaskCreateLaunchClaim checks in PostgreSQL whether (owner, attempt) is
// still the active unexpired claim and whether the task was already durably
// dispatched or bootstrapped.
func (d *DB) VerifyTaskCreateLaunchClaim(req *TaskCreateRequest, taskID int64, owner string, attempt int64) (TaskLaunchAcceptResult, error) {
	tx, err := d.Begin()
	if err != nil {
		return TaskLaunchAcceptResult{}, err
	}
	defer tx.Rollback()
	var rowTaskID int64
	var curState string
	var curOwner sql.NullString
	var curAttempt int64
	var leaseValid bool
	err = tx.QueryRow(`SELECT task_id,launch_state,launch_owner,launch_attempt,
 (launch_lease_until IS NOT NULL AND launch_lease_until > clock_timestamp())
 FROM task_create_requests
 WHERE user_id=$1 AND scope=$2 AND request_id=$3 FOR SHARE`,
		req.UserID, req.Scope, req.RequestID).Scan(&rowTaskID, &curState, &curOwner, &curAttempt, &leaseValid)
	if err != nil {
		return TaskLaunchAcceptResult{}, err
	}
	if rowTaskID != taskID {
		return TaskLaunchAcceptResult{}, fmt.Errorf("idempotency record task mismatch: %d != %d", rowTaskID, taskID)
	}
	if curState == "launched" {
		return TaskLaunchAcceptResult{AlreadyLaunched: true}, nil
	}
	if curState != "launching" || !curOwner.Valid || curOwner.String != owner || curAttempt != attempt || !leaseValid {
		return TaskLaunchAcceptResult{StaleClaim: true}, nil
	}
	already, err := taskLaunchBlockedTx(tx, taskID)
	if err != nil {
		return TaskLaunchAcceptResult{}, err
	}
	if already {
		return TaskLaunchAcceptResult{AlreadyDispatched: true}, nil
	}
	return TaskLaunchAcceptResult{}, nil
}

// AcceptTaskCreateLaunch reserves the unique dispatch slot under the current
// claim. It does not acknowledge receipt on behalf of the scheduler.
func (d *DB) AcceptTaskCreateLaunch(req *TaskCreateRequest, taskID int64, owner string, attempt int64) (TaskLaunchAcceptResult, error) {
	tx, err := d.Begin()
	if err != nil {
		return TaskLaunchAcceptResult{}, err
	}
	defer tx.Rollback()
	var rowTaskID int64
	var curState string
	var curOwner sql.NullString
	var curAttempt int64
	var leaseValid bool
	err = tx.QueryRow(`SELECT task_id,launch_state,launch_owner,launch_attempt,
 (launch_lease_until IS NOT NULL AND launch_lease_until > clock_timestamp())
 FROM task_create_requests
 WHERE user_id=$1 AND scope=$2 AND request_id=$3 FOR UPDATE`,
		req.UserID, req.Scope, req.RequestID).Scan(&rowTaskID, &curState, &curOwner, &curAttempt, &leaseValid)
	if err != nil {
		return TaskLaunchAcceptResult{}, err
	}
	if rowTaskID != taskID {
		return TaskLaunchAcceptResult{}, fmt.Errorf("idempotency record task mismatch: %d != %d", rowTaskID, taskID)
	}
	if curState == "launched" {
		return TaskLaunchAcceptResult{AlreadyLaunched: true}, nil
	}
	if curState != "launching" || !curOwner.Valid || curOwner.String != owner || curAttempt != attempt || !leaseValid {
		return TaskLaunchAcceptResult{StaleClaim: true}, nil
	}
	already, err := taskLaunchBlockedTx(tx, taskID)
	if err != nil {
		return TaskLaunchAcceptResult{}, err
	}
	if already {
		return TaskLaunchAcceptResult{AlreadyDispatched: true}, nil
	}
	var acceptedID int64
	err = tx.QueryRow(`INSERT INTO task_launch_dispatches(task_id,user_id,scope,request_id,launch_owner,launch_attempt)
 VALUES($1,$2,$3,$4,$5,$6)
 ON CONFLICT DO NOTHING
 RETURNING task_id`,
		taskID, req.UserID, req.Scope, req.RequestID, owner, attempt).Scan(&acceptedID)
	if errors.Is(err, sql.ErrNoRows) {
		return TaskLaunchAcceptResult{AlreadyDispatched: true}, nil
	}
	if err != nil {
		return TaskLaunchAcceptResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskLaunchAcceptResult{}, err
	}
	return TaskLaunchAcceptResult{Accepted: true}, nil
}

// TaskAlreadyBootstrapped reports confirmation, not merely a reservation.
func (d *DB) TaskAlreadyBootstrapped(taskID int64) (bool, error) {
	var bootstrapped bool
	err := d.QueryRow(`SELECT `+taskLaunchConfirmedSQL+` FROM tasks t WHERE t.id=$1`, taskID).Scan(&bootstrapped)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return bootstrapped, err
}

// ListRecoverableTaskCreateLaunches returns unexpired task creation records
// that are pending or whose launching DB-clock lease has expired. Uses the
// exact same claimability rule as ClaimTaskCreateLaunch (never preempting an
// active unexpired lease owned by another instance).
func (d *DB) ListRecoverableTaskCreateLaunches() ([]RecoverableTaskCreateLaunch, error) {
	rows, err := d.Query(`SELECT r.user_id,r.scope,r.request_id::text,r.digest,r.task_id,r.launch_state,r.seed_first_intent
 FROM task_create_requests r
 JOIN tasks t ON t.id=r.task_id
 WHERE r.created_at > clock_timestamp()-interval '24 hours'
   AND t.deleted_at IS NULL AND t.archived_at IS NULL
   AND (
     r.launch_state = 'pending'
     OR (r.launch_state = 'launching' AND (r.launch_lease_until IS NULL OR r.launch_lease_until <= clock_timestamp()))
   )
 ORDER BY r.created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RecoverableTaskCreateLaunch
	for rows.Next() {
		var item RecoverableTaskCreateLaunch
		if err := rows.Scan(&item.Req.UserID, &item.Req.Scope, &item.Req.RequestID, &item.Req.Digest,
			&item.TaskID, &item.LaunchState, &item.SeedFirstIntent); err != nil {
			return nil, err
		}
		item.Req.SeedFirstIntent = item.SeedFirstIntent
		out = append(out, item)
	}
	return out, rows.Err()
}

// NextRecoverableTaskCreateWait reports whether any task creation launch is
// immediately recoverable or when the earliest active launching lease expires
// according to PostgreSQL clock_timestamp().
func (d *DB) NextRecoverableTaskCreateWait() (wait time.Duration, hasImmediate bool, err error) {
	var minSecs sql.NullFloat64
	err = d.QueryRow(`SELECT
 EXISTS(
   SELECT 1 FROM task_create_requests r
   JOIN tasks t ON t.id=r.task_id
   WHERE r.created_at > clock_timestamp()-interval '24 hours'
     AND t.deleted_at IS NULL AND t.archived_at IS NULL
     AND (r.launch_state='pending' OR (r.launch_state='launching' AND (r.launch_lease_until IS NULL OR r.launch_lease_until<=clock_timestamp())))
 ),
 (
   SELECT EXTRACT(EPOCH FROM MIN(r.launch_lease_until - clock_timestamp()))
   FROM task_create_requests r
   JOIN tasks t ON t.id=r.task_id
   WHERE r.launch_state='launching'
     AND r.created_at > clock_timestamp()-interval '24 hours'
     AND t.deleted_at IS NULL AND t.archived_at IS NULL
     AND r.launch_lease_until > clock_timestamp()
 )`).Scan(&hasImmediate, &minSecs)
	if err != nil || hasImmediate || !minSecs.Valid {
		return 0, hasImmediate, err
	}
	if minSecs.Float64 <= 0 {
		return 0, true, nil
	}
	return time.Duration(minSecs.Float64 * float64(time.Second)), false, nil
}

func (d *DB) createTaskWithOptions(description, goal string, opts TaskCreateOptions) (TaskCreateResult, error) {
	if len(opts.SourceTaskIDs) > MaxTaskSourceCount {
		return TaskCreateResult{}, fmt.Errorf("too many source tasks: got %d, maximum is %d", len(opts.SourceTaskIDs), MaxTaskSourceCount)
	}
	companyIDs, err := NormalizeTaskCompanyIDs(opts.CompanyIDs)
	if err != nil {
		return TaskCreateResult{}, err
	}
	opts.CompanyIDs = companyIDs
	if err := runTaskCreateHook("begin"); err != nil {
		return TaskCreateResult{}, err
	}
	tx, err := d.Begin()
	if err != nil {
		return TaskCreateResult{}, err
	}
	defer tx.Rollback()
	if opts.CreateRequest != nil {
		var digest []byte
		var existingTaskID int64
		var existingLaunch string
		var withinTTL bool
		err := tx.QueryRow(`SELECT digest,task_id,launch_state,
 created_at >= clock_timestamp() - ($4 * interval '1 second')
 FROM task_create_requests
 WHERE user_id=$1 AND scope=$2 AND request_id=$3 FOR UPDATE`,
			opts.CreateRequest.UserID, opts.CreateRequest.Scope, opts.CreateRequest.RequestID, int64(TaskCreateRequestTTL/time.Second)).Scan(&digest, &existingTaskID, &existingLaunch, &withinTTL)
		if err == nil {
			if !bytes.Equal(digest, opts.CreateRequest.Digest) {
				return TaskCreateResult{}, ErrTaskCreateConflict
			}
			if withinTTL {
				task, terr := d.GetTask(existingTaskID)
				if terr != nil {
					return TaskCreateResult{}, terr
				}
				if task == nil {
					return TaskCreateResult{}, sql.ErrNoRows
				}
				return TaskCreateResult{Task: task, TaskID: existingTaskID, Replayed: true, LaunchPending: existingLaunch != "launched"}, nil
			}
			if _, err := tx.Exec(`DELETE FROM task_create_requests WHERE user_id=$1 AND scope=$2 AND request_id=$3`,
				opts.CreateRequest.UserID, opts.CreateRequest.Scope, opts.CreateRequest.RequestID); err != nil {
				return TaskCreateResult{}, err
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return TaskCreateResult{}, err
		}
	}
	var expID int64
	if err := tx.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`, description, goal).Scan(&expID); err != nil {
		return TaskCreateResult{}, err
	}
	// origin fact: the exploration graph's root, a KindFact node (state='origin')
	// holding the original task description. Goals/intents/findings descend from
	// it, and the seeded target asset is anchored to it as lineage (the asset graph
	// is global and shared, not isolated per task). Being a fact (not a special 'begin' kind) lets every
	// intent uniformly connect to a fact node, including the first ones.
	originPayload, _ := json.Marshal(map[string]any{
		"summary":     "Task origin: " + description + "; Goal: " + goal,
		"description": description,
		"goal":        goal,
	})
	if _, err := tx.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 0, 'origin', 'system')`, expID, string(originPayload)); err != nil {
		return TaskCreateResult{}, err
	}
	if opts.TimeoutSeconds < 0 {
		opts.TimeoutSeconds = 0
	}
	opts.PlanHeartbeatSeconds = normalizeHeartbeat(opts.PlanHeartbeatSeconds)
	taskMode, coverageProfile, coverageRiskClasses, err := NormalizeTaskModeAndCoverage(opts.TaskMode, opts.CoverageProfile, opts.CoverageRiskClasses)
	if err != nil {
		return TaskCreateResult{}, err
	}
	coverageEnabled := opts.CoverageEnabled == nil || *opts.CoverageEnabled
	if taskMode == TaskModeCoverage {
		coverageEnabled = true
	}
	riskClassesJSON, _ := json.Marshal(coverageRiskClasses)
	if len(coverageRiskClasses) == 0 {
		riskClassesJSON = []byte("[]")
	}
	var categoryName string
	if opts.CategoryID != nil {
		if *opts.CategoryID <= 0 {
			return TaskCreateResult{}, fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
		}
		if err := tx.QueryRow(`SELECT name FROM task_categories WHERE id=$1`, *opts.CategoryID).Scan(&categoryName); err != nil {
			if err == sql.ErrNoRows {
				return TaskCreateResult{}, ErrTaskCategoryNotFound
			}
			return TaskCreateResult{}, err
		}
	}
	var active *int64
	if len(opts.LLMProfileIDs) > 0 {
		id := opts.LLMProfileIDs[0]
		active = &id
	}
	quietMode := true
	if opts.PlanQuietMode != nil {
		quietMode = *opts.PlanQuietMode
	}
	t := &Task{
		Name: opts.Name, CategoryID: opts.CategoryID, CategoryName: categoryName,
		Description: description, Goal: goal, ExplorationID: expID,
		LLMProfileID: active, ActiveLLMProfileID: active,
		LLMProfileIDs:  append([]int64(nil), opts.LLMProfileIDs...),
		SourceTaskIDs:  append([]int64(nil), opts.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), opts.CompanyIDs...),
		TimeoutSeconds: opts.TimeoutSeconds, PlanHeartbeatSeconds: opts.PlanHeartbeatSeconds,
		PlanQuietMode:       quietMode,
		CoverageEnabled:     coverageEnabled,
		TaskMode:            taskMode,
		CoverageProfile:     coverageProfile,
		CoverageRiskClasses: coverageRiskClasses,
	}
	rotate := false
	if opts.LLMRotate != nil {
		rotate = *opts.LLMRotate
	}
	t.LLMRotate = rotate
	hasScope := len(opts.CompanyIDs) > 0 || len(opts.InterceptRules) > 0
	targetGateOptOut := false
	if opts.TargetGate != nil {
		t.TargetGate = *opts.TargetGate
		targetGateOptOut = !*opts.TargetGate
	} else {
		t.TargetGate = hasScope
	}
	if err := tx.QueryRow(`
INSERT INTO tasks(name, category_id, description, goal, exploration_id, llm_profile_id, active_llm_profile_id, timeout_seconds, plan_heartbeat_seconds, plan_quiet_mode, coverage_enabled, llm_rotate, target_gate, target_gate_opt_out, task_mode, coverage_profile, coverage_risk_classes, turbo)
VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
RETURNING id, status, paused, created_at`, opts.Name, opts.CategoryID, description, goal, expID, active, opts.TimeoutSeconds, opts.PlanHeartbeatSeconds, quietMode, coverageEnabled, rotate, t.TargetGate, targetGateOptOut, taskMode, coverageProfile, string(riskClassesJSON), opts.Turbo).Scan(&t.ID, &t.Status, &t.Paused, &t.CreatedAt); err != nil {
		return TaskCreateResult{}, err
	}
	t.Turbo = opts.Turbo
	if t.Turbo {
		// A task created in Turbo mode records who asked for it, like a switch
		// made later through the API.
		if err := recordTurboChange(d, tx, expID, t.ID, false, true, opts.TurboChangedBy, opts.TurboClientIP); err != nil {
			return TaskCreateResult{}, err
		}
	}
	if err := insertTaskRelations(tx, t.ID, opts.SourceTaskIDs); err != nil {
		return TaskCreateResult{}, err
	}
	if err := insertTaskCompanies(tx, t.ID, opts.CompanyIDs, !opts.CompanyScopeByAgent, opts.CompanyScopeCallerID); err != nil {
		return TaskCreateResult{}, err
	}
	if err := insertTaskLLMProfiles(tx, t.ID, opts.LLMProfileIDs); err != nil {
		return TaskCreateResult{}, err
	}
	if err := insertTaskInterceptRules(tx, t.ID, opts.InterceptRules); err != nil {
		return TaskCreateResult{}, err
	}
	if opts.AutoBindVaultScope != nil {
		if opts.VaultPolicyActor <= 0 {
			return TaskCreateResult{}, fmt.Errorf("vault policy actor is required")
		}
		if err := runTaskCreateHook("policy"); err != nil {
			return TaskCreateResult{}, err
		}
		if _, err := tx.Exec(`INSERT INTO task_auth_policies(task_id,auto_bind_vault_scope,updated_by,updated_at,revision)
 VALUES($1,$2,$3,now(),1)`, t.ID, *opts.AutoBindVaultScope, opts.VaultPolicyActor); err != nil {
			return TaskCreateResult{}, err
		}
	}
	if opts.CreateRequest != nil {
		if err := runTaskCreateHook("idempotency"); err != nil {
			return TaskCreateResult{}, err
		}
		if _, err := tx.Exec(`INSERT INTO task_create_requests(user_id,scope,request_id,digest,task_id,launch_state,seed_first_intent)
 VALUES($1,$2,$3,$4,$5,'pending',$6)`,
			opts.CreateRequest.UserID, opts.CreateRequest.Scope, opts.CreateRequest.RequestID, opts.CreateRequest.Digest, t.ID, opts.CreateRequest.SeedFirstIntent); err != nil {
			return TaskCreateResult{}, err
		}
	}
	if len(opts.LLMProfileIDs) == 0 {
		t.LLMFailoverState = "default"
	} else {
		t.LLMFailoverState = "ready"
	}
	if err := runTaskCreateHook("commit"); err != nil {
		return TaskCreateResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskCreateResult{}, err
	}
	return TaskCreateResult{Task: t, TaskID: t.ID, LaunchPending: opts.CreateRequest != nil}, nil
}

func insertTaskCompanies(tx *sql.Tx, taskID int64, companyIDs []int64, approvedByOperator bool, callerTaskID int64) error {
	if len(companyIDs) == 0 {
		return nil
	}
	// Company scope edits rebuild assets.company_id. Serialize the creation-time
	// snapshot with those edits so the task sees one committed attribution state.
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	src := "manual"
	if !approvedByOperator {
		src = "agent"
	}
	// #830: migration 0025 made each company-scope row an explicit operator
	// decision, so a company whose whole inventory is operator-approved carries
	// standing operator consent. An LLM-selected company of that kind grants
	// nothing new at spawn: its task link is inserted approved and its grant
	// frozen, exactly as an operator selection would, and chat-spawned tasks
	// stop starting with an empty allowlist against a company the operator
	// configured. A company holding any agent-written (unapproved) row, or with
	// no scope rows at all, stays coverage-only: add_company_scope and invented
	// ids still cannot self-grant. Provenance is kept either way: source stays
	// agent, the approval column records who consented.
	// #841 review 6154399166 adds the trust boundary: that consent only flows
	// to a child through a caller that already reaches the company, so an
	// agent spawn inherits only within the calling task's operator-approved
	// companies, and a spawn with no task caller (chat session, direct API)
	// inherits nothing silently.
	var inherited []int64
	if !approvedByOperator {
		var err error
		inherited, err = companiesInheritableByCallerTx(tx, companyIDs, callerTaskID)
		if err != nil {
			return err
		}
	}
	grantIDs := companyIDs
	if !approvedByOperator {
		grantIDs = inherited
	}
	if grantIDs == nil {
		grantIDs = []int64{}
	}
	var inserted int
	err := tx.QueryRow(`
WITH requested(company_id, position) AS (
    SELECT company_id, position
    FROM unnest($2::bigint[]) WITH ORDINALITY AS requested(company_id, position)
), inserted AS (
    INSERT INTO task_scope(task_id, kind, company_id, source, reason, approved_by_operator)
    SELECT $1, 'company', companies.id, $3, 'associated with company at task creation',
           $4::boolean OR requested.company_id = ANY($5::bigint[])
    FROM requested
    JOIN companies ON companies.id=requested.company_id
    ORDER BY requested.position
    RETURNING company_id
)
SELECT count(*) FROM inserted`, taskID, companyIDs, src, approvedByOperator, grantIDs).Scan(&inserted)
	if err != nil {
		return err
	}
	if inserted != len(companyIDs) {
		return fmt.Errorf("%w: one or more companies do not exist", ErrTaskCompanyNotFound)
	}

	// Updating task_ids fires sync_task_asset_links, which first creates generic
	// source rows. The provenance upsert must therefore run afterwards so the
	// company name and creation-time reason remain visible to operators.
	if _, err := tx.Exec(`
UPDATE assets
SET task_ids=CASE
    WHEN $1=ANY(task_ids) THEN task_ids
    ELSE array_append(task_ids, $1)
END
WHERE company_id=ANY($2::bigint[])`, taskID, companyIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(`
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, asset.id, $3, 'associated with company at task creation: ' || company.name
FROM assets asset
JOIN companies company ON company.id=asset.company_id
WHERE asset.company_id=ANY($2::bigint[])
  AND $1=ANY(asset.task_ids)
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=NULL`, taskID, companyIDs, taskCompanyAssetSource); err != nil {
		return err
	}
	if len(grantIDs) > 0 {
		// Freeze the company inventory this operator decision covers: the
		// sandbox proxy reads the snapshot, not live company_scope/assets. For
		// an agent spawn that is only the inherited companies; the snapshot
		// itself copies 0025-approved rows only.
		if err := snapshotCompanyEgress(tx, taskID, grantIDs); err != nil {
			return err
		}
	}
	return nil
}

// companiesInheritableByCallerTx returns the requested companies whose egress
// inheritance is consented twice over: the company's company_scope inventory
// exists and is entirely operator-approved (the company-level consent
// migration 0025 introduced), AND the calling task holds its own
// operator-approved link to that company (#841, review 6154399166). Selecting
// such a company at spawn introduces no address the operator has not already
// approved for it and no reach the caller did not already have; companies
// without scope rows (an id the LLM invented, or an empty inventory),
// companies holding any unapproved row, and companies the caller cannot reach
// are excluded - promoting those would let the agent widen its own sandbox. A
// callerTaskID of 0 (chat session, direct API) inherits nothing: the child
// starts coverage-only until the operator confirms the link on the task scope.
func companiesInheritableByCallerTx(tx *sql.Tx, companyIDs []int64, callerTaskID int64) ([]int64, error) {
	if len(companyIDs) == 0 || callerTaskID <= 0 {
		return nil, nil
	}
	rows, err := tx.Query(`
SELECT ids.id
FROM unnest($1::bigint[]) AS ids(id)
WHERE EXISTS (SELECT 1 FROM company_scope cs WHERE cs.company_id = ids.id)
  AND NOT EXISTS (SELECT 1 FROM company_scope cs
                  WHERE cs.company_id = ids.id
                    AND cs.approved_by_operator IS DISTINCT FROM TRUE)
  AND EXISTS (SELECT 1 FROM task_scope ts
              WHERE ts.task_id = $2
                AND ts.kind = 'company'
                AND ts.company_id = ids.id
                AND ts.approved_by_operator IS TRUE)
ORDER BY ids.id`, companyIDs, callerTaskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func insertTaskRelations(tx *sql.Tx, taskID int64, sourceIDs []int64) error {
	seen := map[int64]bool{}
	for _, sourceID := range sourceIDs {
		if sourceID <= 0 || sourceID == taskID || seen[sourceID] {
			return fmt.Errorf("invalid or duplicate source task id %d", sourceID)
		}
		seen[sourceID] = true
		res, err := tx.Exec(`INSERT INTO task_relations(task_id, source_task_id)
SELECT $1, id FROM tasks WHERE id=$2 AND deleted_at IS NULL`, taskID, sourceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("source task %d not found", sourceID)
		}
	}
	return nil
}

func insertTaskLLMProfiles(tx *sql.Tx, taskID int64, profileIDs []int64) error {
	seen := map[int64]bool{}
	for position, profileID := range profileIDs {
		if profileID <= 0 || seen[profileID] {
			return fmt.Errorf("invalid or duplicate LLM profile id %d", profileID)
		}
		seen[profileID] = true
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)`, taskID, profileID, position); err != nil {
			return err
		}
	}
	return nil
}

const taskCols = `id, COALESCE(name,''), category_id,
COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
description, goal, exploration_id, status, paused, queued, queued_at, COALESCE(queue_mode,''), llm_profile_id, active_llm_profile_id, COALESCE(parent_ref,''), pinned_at, created_at, completed_at, COALESCE(timeout_seconds,0), COALESCE(plan_heartbeat_seconds,300), COALESCE(plan_quiet_mode,true), COALESCE(coverage_enabled,true), COALESCE(llm_rotate,false), first_run_at, deadline_at, target_gate, COALESCE(task_mode,'goal'), COALESCE(coverage_profile,''), COALESCE(coverage_risk_classes,'[]'::jsonb), turbo`

func scanTask(sc interface{ Scan(...any) error }) (*Task, error) {
	var t Task
	var rawRiskClasses []byte
	if err := sc.Scan(&t.ID, &t.Name, &t.CategoryID, &t.CategoryName, &t.Description, &t.Goal, &t.ExplorationID, &t.Status, &t.Paused, &t.Queued, &t.QueuedAt, &t.QueueMode, &t.LLMProfileID, &t.ActiveLLMProfileID, &t.ParentRef, &t.PinnedAt, &t.CreatedAt, &t.CompletedAt, &t.TimeoutSeconds, &t.PlanHeartbeatSeconds, &t.PlanQuietMode, &t.CoverageEnabled, &t.LLMRotate, &t.FirstRunAt, &t.DeadlineAt, &t.TargetGate, &t.TaskMode, &t.CoverageProfile, &rawRiskClasses, &t.Turbo); err != nil {
		return nil, err
	}
	if len(rawRiskClasses) > 0 {
		_ = json.Unmarshal(rawRiskClasses, &t.CoverageRiskClasses)
	}
	if t.TaskMode == "" {
		t.TaskMode = TaskModeGoal
	}
	t.Pinned = t.PinnedAt != nil
	return &t, nil
}

// SetParentRef records a task's parent task id (orchestration agent spawn_task association).
func (d *DB) SetParentRef(id int64, parentRef string) error {
	_, err := d.Exec(`UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1`, id, parentRef)
	return err
}

// ListTasks returns alive tasks with pinned tasks first, then newest ids.
func (d *DB) ListTasks() ([]*Task, error) {
	// id is a BIGSERIAL, so tasks created at the same instant still have a stable, unique order.
	rows, err := d.Query(`SELECT ` + taskCols + ` FROM tasks WHERE deleted_at IS NULL
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := d.hydrateTasksContext(out); err != nil {
		return nil, err
	}
	return out, nil
}

// TaskPatch updates task list metadata without changing execution state.
type TaskPatch struct {
	Name   *string
	Pinned *bool
	// PlanQuietMode flips the per-task quiet-mode switch (#86); nil = leave unchanged.
	PlanQuietMode *bool
	// TargetGate flips the per-task target-gate opt-in; nil = leave unchanged.
	TargetGate *bool
	// Turbo flips the per-task Turbo mode; nil = leave unchanged.
	Turbo     *bool
	ChangedBy string
	ClientIP  string
}

// UpdateTask applies a metadata patch and records target gate and Turbo mode
// changes in task activity.
// Re-pinning an already pinned task preserves its original position.
func (d *DB) UpdateTask(id int64, patch TaskPatch) (*Task, error) {
	if patch.TargetGate == nil && patch.Turbo == nil {
		return updateTask(d, id, patch)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Lock the row so concurrent patches record the value they actually replace.
	// The Turbo decisions lock the same row, so a switch off that commits here is
	// never followed by an automatic decision.
	var before, turboBefore bool
	err = tx.QueryRow(`SELECT target_gate, turbo FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, id).Scan(&before, &turboBefore)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	task, err := updateTask(tx, id, patch)
	if err != nil || task == nil {
		return nil, err
	}
	if before != task.TargetGate {
		metadata, err := json.Marshal(map[string]any{
			"task_id": id, "changed_by": patch.ChangedBy, "client_ip": patch.ClientIP,
			"before": before, "after": task.TargetGate,
		})
		if err != nil {
			return nil, err
		}
		_, err = d.Exploration(task.ExplorationID).appendActivity(tx, Activity{
			Worker: "system", Kind: "target_gate_changed",
			Summary:  fmt.Sprintf("Target gate changed from %t to %t", before, task.TargetGate),
			Metadata: metadata,
		})
		if err != nil {
			return nil, err
		}
	}
	if turboBefore != task.Turbo {
		if err := recordTurboChange(d, tx, task.ExplorationID, id, turboBefore, task.Turbo, patch.ChangedBy, patch.ClientIP); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return task, nil
}

// recordTurboChange appends the task activity of a Turbo mode switch: who
// switched it and from where, in the transaction that commits the switch.
func recordTurboChange(d *DB, tx *sql.Tx, explorationID, taskID int64, before, after bool, changedBy, clientIP string) error {
	metadata, err := json.Marshal(map[string]any{
		"task_id": taskID, "changed_by": changedBy, "client_ip": clientIP,
		"before": before, "after": after,
	})
	if err != nil {
		return err
	}
	_, err = d.Exploration(explorationID).appendActivity(tx, Activity{
		Worker: "system", Kind: "turbo_changed",
		Summary:  fmt.Sprintf("Turbo mode changed from %t to %t", before, after),
		Metadata: metadata,
	})
	return err
}

func updateTask(q queryRower, id int64, patch TaskPatch) (*Task, error) {
	task, err := scanTask(q.QueryRow(`UPDATE tasks SET
	name = CASE WHEN $2::boolean THEN $3 ELSE name END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END,
	plan_quiet_mode = CASE WHEN $5::boolean THEN $6 ELSE plan_quiet_mode END,
	target_gate = CASE WHEN $7::boolean THEN $8 ELSE target_gate END,
	target_gate_opt_out = CASE WHEN $7::boolean THEN (NOT $8) ELSE target_gate_opt_out END,
	turbo = CASE WHEN $9::boolean THEN $10 ELSE turbo END
WHERE id=$1 AND deleted_at IS NULL
RETURNING `+taskCols, id, patch.Name != nil, patch.Name, patch.Pinned, patch.PlanQuietMode != nil, patch.PlanQuietMode, patch.TargetGate != nil, patch.TargetGate, patch.Turbo != nil, patch.Turbo))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return task, nil
}

// GetTask returns one alive task (nil if not found/deleted).
func (d *DB) GetTask(id int64) (*Task, error) {
	t, err := scanTask(d.QueryRow(`SELECT `+taskCols+` FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id))
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return nil, nil
		}
		return nil, err
	}
	if err := d.hydrateTaskContext(t); err != nil {
		return nil, err
	}
	return t, nil
}

// SetPaused persists a task's paused flag.
func (d *DB) SetPaused(id int64, paused bool) error {
	_, err := d.Exec(`UPDATE tasks SET paused=$1 WHERE id=$2`, paused, id)
	return err
}

// Enqueue places a task at the tail of the persistent admission queue. Repeating
// the operation while it is already queued keeps its original FIFO position.
func (d *DB) Enqueue(id int64, mode string) error {
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	_, err := d.Exec(`UPDATE tasks
SET queued=true,
    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
    queue_mode=CASE
        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
        ELSE 'resume'
    END
WHERE id=$1`, id, mode)
	return err
}

// Dequeue removes the concurrency hold. clearMode is false when a user pauses a
// queued task, preserving whether its next admission must bootstrap or resume.
func (d *DB) Dequeue(id int64, clearMode bool) error {
	_, err := d.Exec(`UPDATE tasks
SET queued=false,
    queued_at=NULL,
    queue_mode=CASE WHEN $2 THEN '' ELSE queue_mode END
WHERE id=$1`, id, clearMode)
	return err
}

// SetQueued is the compatibility helper used by older callers and tests. New
// scheduling code should use Enqueue/Dequeue so FIFO metadata is explicit.
func (d *DB) SetQueued(id int64, queued bool) error {
	if queued {
		return d.Enqueue(id, "bootstrap")
	}
	return d.Dequeue(id, true)
}

// SetStatus updates a task's lifecycle status. Entering a terminal state
// (done/failed/timeout) stamps completed_at once (COALESCE keeps the first stamp
// stable); moving back to a non-terminal state clears it, so a re-run has no stale
// finish time (and no stale end_reason).
func (d *DB) SetStatus(id int64, status string) error {
	_, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END,
       end_reason = CASE WHEN $1 IN ('done','failed','timeout') THEN end_reason ELSE '' END
 WHERE id = $2`, status, id)
	return err
}

// SetTerminalStatusGuarded sets a terminal status only when the task is NOT already
// terminal, so a completed↔timeout race resolves to the first writer (won=true).
// Returns won=false (no error) when another terminal status already stuck — the
// caller then leaves it alone. Non-terminal transitions / re-run still use SetStatus.
// endReason is stored with the status in the same statement (empty = normal end,
// EndReasonBudget = run-budget wrap-up); a losing writer stores nothing.
func (d *DB) SetTerminalStatusGuarded(id int64, status, endReason string) (won bool, err error) {
	res, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = COALESCE(completed_at, now()),
       end_reason = $3
 WHERE id = $2 AND status NOT IN ('done','failed','timeout')`, status, id, endReason)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ClearRunEndReason drops the end_reason of a task that is running again (a
// revived run). A terminal task keeps its reason.
func (d *DB) ClearRunEndReason(id int64) error {
	_, err := d.Exec(`UPDATE tasks SET end_reason='' WHERE id=$1 AND end_reason<>'' AND status NOT IN ('done','failed','timeout')`, id)
	return err
}

// StampFirstRun records a task's first-real-run moment and computes its absolute
// deadline (= now + timeoutSeconds). Idempotent: only stamps when first_run_at is
// still NULL, so restarts / re-entries keep the original clock. timeoutSeconds<=0
// leaves deadline_at NULL (no limit). Returns the resulting deadline (nil = unlimited/unchanged).
func (d *DB) StampFirstRun(id int64, timeoutSeconds int) (*time.Time, error) {
	var deadline *time.Time
	err := d.QueryRow(`
UPDATE tasks
   SET first_run_at = COALESCE(first_run_at, now()),
       deadline_at  = CASE
           WHEN first_run_at IS NOT NULL THEN deadline_at            -- already stamped: leave it
           WHEN $2 > 0 THEN now() + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1
 RETURNING deadline_at`, id, timeoutSeconds).Scan(&deadline)
	return deadline, err
}

// DeleteTask preserves the historical behavior: remove the task and its
// exploration subgraph while retaining global assets.
func (d *DB) DeleteTask(id int64) error {
	_, err := d.DeleteTaskCascade(id, false, false)
	return err
}

// DeleteTaskCascade hard-deletes a task and its exploration subgraph
// (nodes/edges/activity via ON DELETE CASCADE). Optional standalone findings and
// assets owned only by this task are deleted in the same transaction; shared
// assets are retained and only have this task id detached. deleteLLMRecords is
// optional to preserve callers of the original two-option API.
func (d *DB) DeleteTaskCascade(id int64, deleteAssets, deleteFindings bool, deleteLLMRecords ...bool) (TaskDeleteResult, error) {
	deleteRecords := len(deleteLLMRecords) > 0 && deleteLLMRecords[0]
	return d.DeleteTaskCascadePrepared(id, deleteAssets, deleteFindings, deleteRecords, nil)
}

// DeleteTaskCascadePrepared coordinates reversible external deletion with the
// PostgreSQL cascade. When prepare is non-nil, host ownership is resolved and
// prepare is invoked inside this transaction while asset and anchor writers are
// excluded. The locks remain held through commit, closing the window where a
// host could become shared after its traffic had already been staged.
//
// prepare must only stage reversible work. Any returned error or later database
// error rolls PostgreSQL back; the caller remains responsible for rolling back
// external work that its callback staged successfully.
func (d *DB) DeleteTaskCascadePrepared(
	id int64,
	deleteAssets, deleteFindings, deleteLLMRecords bool,
	prepare func(TaskDeletePreparation) error,
) (TaskDeleteResult, error) {
	var result TaskDeleteResult
	tx, err := d.Begin()
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE`, id).Scan(&expID); err != nil {
		if err == sql.ErrNoRows {
			return result, nil // already gone
		}
		return result, err
	}

	// SHARE ROW EXCLUSIVE conflicts with every INSERT/UPDATE/DELETE on these
	// tables and with another coordinated deletion. Taking both in one fixed order
	// prevents phantoms (a distinct asset row for the same host) as well as new
	// ownership/anchor references until the deletion transaction commits.
	if deleteAssets || prepare != nil {
		if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return result, err
		}
	}
	if prepare != nil {
		hosts, err := hostsForTaskDeletion(tx, id, expID)
		if err != nil {
			return result, err
		}
		if err := prepare(TaskDeletePreparation{
			ExplorationID: expID,
			TrafficHosts:  hosts,
		}); err != nil {
			return result, err
		}
	}
	if deleteAssets {
		// Ownership is the union of explicit task_ids and this exploration's anchors.
		// An asset is deletable only when no other live task references it through
		// either mechanism. This covers legacy anchor-only seeds without destroying
		// evidence anchored by another task.
		res, err := tx.Exec(`
WITH candidate_assets AS (
  SELECT id FROM assets WHERE $1 = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
),
deletable AS (
  SELECT a.id
  FROM assets a
  JOIN candidate_assets c ON c.id=a.id
  WHERE NOT EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) AND NOT EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
  )
)
DELETE FROM assets a USING deletable d WHERE a.id=d.id`, id, expID)
		if err != nil {
			return result, err
		}
		result.AssetsDeleted, _ = res.RowsAffected()

		res, err = tx.Exec(`UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE $1 = ANY(task_ids)`, id)
		if err != nil {
			return result, err
		}
		result.AssetsDetached, _ = res.RowsAffected()
	}
	if deleteFindings {
		res, err := tx.Exec(`DELETE FROM findings WHERE task_id = $1`, id)
		if err != nil {
			return result, err
		}
		result.FindingsDeleted, _ = res.RowsAffected()
	}
	if deleteLLMRecords {
		res, err := tx.Exec(`DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(id, 10))
		if err != nil {
			return result, err
		}
		result.LLMRecordsDeleted, _ = res.RowsAffected()
	}
	// llm_usage (the token metering ledger) is intentionally NOT deleted with the
	// task — it is kept as historical accounting even after the task is gone.
	// Target pins and approval rows are kept as history too: the pins are revoked,
	// the open target requests settled, in this transaction.
	if err := revokeTaskPins(tx, id); err != nil {
		return result, err
	}
	if err := settleTaskTargetRequests(tx, id); err != nil {
		return result, err
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1`, id); err != nil {
		return result, err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return result, err
	}
	return result, tx.Commit()
}

// ExtendTaskTimeout increases timeout_seconds and pushes deadline_at forward by
// addSeconds (or sets deadline_at to now + addSeconds if the task already started).
func (d *DB) ExtendTaskTimeout(id int64, addSeconds int) (int, *time.Time, error) {
	if addSeconds <= 0 {
		return 0, nil, fmt.Errorf("seconds must be positive")
	}
	var timeoutSeconds int
	var deadline *time.Time
	err := d.QueryRow(`
UPDATE tasks
   SET timeout_seconds = CASE
           WHEN timeout_seconds > 0 THEN timeout_seconds + $2
           ELSE $2 END,
       deadline_at = CASE
           WHEN deadline_at IS NOT NULL THEN GREATEST(deadline_at, now()) + make_interval(secs => $2)
           WHEN first_run_at IS NOT NULL THEN now() + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1 AND deleted_at IS NULL
 RETURNING timeout_seconds, deadline_at`, id, addSeconds).Scan(&timeoutSeconds, &deadline)
	return timeoutSeconds, deadline, err
}
