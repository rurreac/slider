package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	workspaceSchemaVersion = 1
	maxBlockTreeDepth      = 16
)

// workspacesPathOverride replaces the user config location in tests.
var workspacesPathOverride string

// BlockTarget identifies what a workspace block connects to.
type BlockTarget struct {
	Transport string `json:"transport,omitempty"`  // "local", "ssh", "slider", or ""
	Hub       string `json:"hub,omitempty"`        // slider hub handle or "ssh"
	SessionID int64  `json:"session_id,omitempty"` // numeric session or ssh host id
	HostID    string `json:"host_id,omitempty"`    // stable Slider HostID or SSH host name
	Host      string `json:"host,omitempty"`       // display hostname
	Cwd       string `json:"cwd,omitempty"`
	AltShell  bool   `json:"alt_shell,omitempty"`
	AdvShell  bool   `json:"adv_shell,omitempty"`
	Query     string `json:"query,omitempty"` // fleet target query (e.g. "@prod-web")
}

// BlockNode is a recursive split-tree node: either a leaf block or a binary split.
type BlockNode struct {
	Type   string       `json:"type"` // "leaf" or "split"
	ID     string       `json:"id,omitempty"`
	Kind   string       `json:"kind,omitempty"`   // "term", "sftp", "tunnels", "fleet"
	Label  string       `json:"label,omitempty"`  // optional human/agent label
	Target *BlockTarget `json:"target,omitempty"` // leaf connection target
	Dir    string       `json:"dir,omitempty"`    // "row" or "col"
	Ratio  float64      `json:"ratio,omitempty"`  // 0.1..0.9 (defaults to 0.5)
	A      *BlockNode   `json:"a,omitempty"`
	B      *BlockNode   `json:"b,omitempty"`
}

// WorkspaceWindow is a tab inside a Session, holding a split tree of blocks.
type WorkspaceWindow struct {
	ID         string     `json:"id"`
	Title      string     `json:"title"`
	Root       *BlockNode `json:"root,omitempty"`
	ActivePane string     `json:"active_pane,omitempty"`
	ZoomPane   string     `json:"zoom_pane,omitempty"`
	Broadcast  bool       `json:"broadcast,omitempty"`
}

// WorkspaceSession groups related windows (e.g. "default", "prod-incident").
type WorkspaceSession struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	ActiveWindow string            `json:"active_window,omitempty"`
	Windows      []WorkspaceWindow `json:"windows"`
	UpdatedAt    string            `json:"updated_at,omitempty"`
}

// LayoutBlueprint is a reusable named window/block layout template.
type LayoutBlueprint struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	Root        *BlockNode `json:"root"`
	UpdatedAt   string     `json:"updated_at,omitempty"`
}

// WorkspaceState is persisted atomically (0600) in workspaces.json.
type WorkspaceState struct {
	Version       int                `json:"version"`
	ActiveSession string             `json:"active_session,omitempty"`
	Sessions      []WorkspaceSession `json:"sessions"`
	Blueprints    []LayoutBlueprint  `json:"blueprints"`
}

// WorkspaceStore manages server-side persistence of Sessions and Layout Blueprints.
type WorkspaceStore struct {
	mu    sync.Mutex
	path  string
	state WorkspaceState
}

func workspacesFile() string {
	if workspacesPathOverride != "" {
		return workspacesPathOverride
	}
	return filepath.Join(DefaultConfigDir(), "workspaces.json")
}

func newWorkspaceStore() *WorkspaceStore {
	ws := &WorkspaceStore{
		path: workspacesFile(),
		state: WorkspaceState{
			Version:    workspaceSchemaVersion,
			Sessions:   []WorkspaceSession{},
			Blueprints: []LayoutBlueprint{},
		},
	}
	ws.load()
	return ws
}

func (ws *WorkspaceStore) load() {
	b, err := os.ReadFile(ws.path)
	if err != nil {
		return
	}
	var st WorkspaceState
	if err := json.Unmarshal(b, &st); err != nil {
		return
	}
	if st.Version == 0 {
		st.Version = workspaceSchemaVersion
	}
	if st.Sessions == nil {
		st.Sessions = []WorkspaceSession{}
	}
	if st.Blueprints == nil {
		st.Blueprints = []LayoutBlueprint{}
	}
	ws.state = st
}

func (ws *WorkspaceStore) saveLocked() error {
	ws.state.Version = workspaceSchemaVersion
	return writeAtomic0600(ws.path, ws.state)
}

// State returns a deep-enough snapshot of all sessions and blueprints.
func (ws *WorkspaceStore) State() WorkspaceState {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	b, _ := json.Marshal(ws.state)
	var out WorkspaceState
	_ = json.Unmarshal(b, &out)
	if out.Sessions == nil {
		out.Sessions = []WorkspaceSession{}
	}
	if out.Blueprints == nil {
		out.Blueprints = []LayoutBlueprint{}
	}
	return out
}

// SaveSessions replaces the full session list and active session ID atomically.
func (ws *WorkspaceStore) SaveSessions(activeSession string, sessions []WorkspaceSession) error {
	for i := range sessions {
		if err := normalizeSession(&sessions[i]); err != nil {
			return err
		}
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if sessions == nil {
		sessions = []WorkspaceSession{}
	}
	ws.state.ActiveSession = strings.TrimSpace(activeSession)
	ws.state.Sessions = sessions
	return ws.saveLocked()
}

// UpsertSession creates or updates one session by ID.
func (ws *WorkspaceStore) UpsertSession(sess WorkspaceSession) (WorkspaceSession, error) {
	if err := normalizeSession(&sess); err != nil {
		return WorkspaceSession{}, err
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	replaced := false
	for i := range ws.state.Sessions {
		if ws.state.Sessions[i].ID == sess.ID {
			ws.state.Sessions[i] = sess
			replaced = true
			break
		}
	}
	if !replaced {
		ws.state.Sessions = append(ws.state.Sessions, sess)
	}
	if ws.state.ActiveSession == "" {
		ws.state.ActiveSession = sess.ID
	}
	if err := ws.saveLocked(); err != nil {
		return WorkspaceSession{}, err
	}
	return sess, nil
}

// DeleteSession removes a session by ID.
func (ws *WorkspaceStore) DeleteSession(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("session id is required")
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	idx := -1
	for i := range ws.state.Sessions {
		if ws.state.Sessions[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("session %q not found", id)
	}
	ws.state.Sessions = append(ws.state.Sessions[:idx], ws.state.Sessions[idx+1:]...)
	if ws.state.ActiveSession == id {
		if len(ws.state.Sessions) > 0 {
			ws.state.ActiveSession = ws.state.Sessions[0].ID
		} else {
			ws.state.ActiveSession = ""
		}
	}
	return ws.saveLocked()
}

// Blueprints returns all saved layout blueprints.
func (ws *WorkspaceStore) Blueprints() []LayoutBlueprint {
	return ws.State().Blueprints
}

// UpsertBlueprint creates or updates a named layout blueprint.
func (ws *WorkspaceStore) UpsertBlueprint(bp LayoutBlueprint) (LayoutBlueprint, error) {
	bp.Name = strings.TrimSpace(bp.Name)
	if bp.Name == "" {
		return LayoutBlueprint{}, errors.New("blueprint name is required")
	}
	if bp.Root == nil {
		return LayoutBlueprint{}, errors.New("blueprint root layout is required")
	}
	if err := validateBlockNode(bp.Root, 0); err != nil {
		return LayoutBlueprint{}, err
	}
	if strings.TrimSpace(bp.ID) == "" {
		bp.ID = "bp-" + newForwardID()
	}
	bp.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	ws.mu.Lock()
	defer ws.mu.Unlock()
	replaced := false
	for i := range ws.state.Blueprints {
		if ws.state.Blueprints[i].ID == bp.ID {
			ws.state.Blueprints[i] = bp
			replaced = true
			break
		}
	}
	if !replaced {
		ws.state.Blueprints = append(ws.state.Blueprints, bp)
	}
	if err := ws.saveLocked(); err != nil {
		return LayoutBlueprint{}, err
	}
	return bp, nil
}

// DeleteBlueprint removes a layout blueprint by ID.
func (ws *WorkspaceStore) DeleteBlueprint(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("blueprint id is required")
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	idx := -1
	for i := range ws.state.Blueprints {
		if ws.state.Blueprints[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("blueprint %q not found", id)
	}
	ws.state.Blueprints = append(ws.state.Blueprints[:idx], ws.state.Blueprints[idx+1:]...)
	return ws.saveLocked()
}

func normalizeSession(s *WorkspaceSession) error {
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" {
		return errors.New("session name is required")
	}
	if strings.TrimSpace(s.ID) == "" {
		s.ID = "sess-" + newForwardID()
	}
	if s.Windows == nil {
		s.Windows = []WorkspaceWindow{}
	}
	for i := range s.Windows {
		w := &s.Windows[i]
		if strings.TrimSpace(w.ID) == "" {
			w.ID = "win-" + newForwardID()
		}
		if w.Root != nil {
			if err := validateBlockNode(w.Root, 0); err != nil {
				return fmt.Errorf("window %q: %w", w.Title, err)
			}
		}
	}
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}

func validateBlockNode(n *BlockNode, depth int) error {
	if n == nil {
		return nil
	}
	if depth > maxBlockTreeDepth {
		return fmt.Errorf("block tree exceeds max depth %d", maxBlockTreeDepth)
	}
	switch n.Type {
	case "leaf":
		switch n.Kind {
		case "":
			n.Kind = "term"
		case "term", "sftp", "tunnels", "fleet":
		default:
			return fmt.Errorf("unknown block kind %q", n.Kind)
		}
		if n.Target != nil {
			switch n.Target.Transport {
			case "", "local", "ssh", "slider":
			default:
				return fmt.Errorf("unknown target transport %q", n.Target.Transport)
			}
		}
		return nil
	case "split":
		if n.Dir != "row" && n.Dir != "col" {
			return fmt.Errorf("invalid split dir %q (want row or col)", n.Dir)
		}
		if n.Ratio == 0 {
			n.Ratio = 0.5
		} else if n.Ratio < 0.1 {
			n.Ratio = 0.1
		} else if n.Ratio > 0.9 {
			n.Ratio = 0.9
		}
		if n.A == nil || n.B == nil {
			return errors.New("split node requires both A and B children")
		}
		if err := validateBlockNode(n.A, depth+1); err != nil {
			return err
		}
		return validateBlockNode(n.B, depth+1)
	default:
		return fmt.Errorf("unknown block node type %q", n.Type)
	}
}
