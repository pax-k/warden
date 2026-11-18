package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Conversation is one chat thread.
type Conversation struct {
	ID      string    `json:"id"`
	Title   string    `json:"title"`
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
}

// ChatRow is one stored chat message.
type ChatRow struct {
	Seq  int    `json:"seq"`
	Role string `json:"role"`
	// Raw is the provider's own message JSON (assistant messages), replayed
	// verbatim to the same provider. Never sent to the browser.
	Raw json.RawMessage `json:"-"`
	// View is the normalized form used to rebuild history and render the UI.
	View      json.RawMessage `json:"view"`
	Created   time.Time       `json:"created"`
	TokensIn  int             `json:"tokens_in,omitempty"`
	TokensOut int             `json:"tokens_out,omitempty"`
}

// CreateConversation inserts a new, empty conversation.
func (s *Store) CreateConversation(ctx context.Context, c Conversation) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO chat_conversations(id,title,created,updated) VALUES (?,?,?,?)`,
		c.ID, c.Title, c.Created.UnixNano(), c.Updated.UnixNano())
	return err
}

// GetConversation loads one conversation.
func (s *Store) GetConversation(ctx context.Context, id string) (Conversation, error) {
	var c Conversation
	var created, updated int64
	err := s.db.QueryRowContext(ctx, `SELECT id,title,created,updated FROM chat_conversations WHERE id=?`, id).Scan(&c.ID, &c.Title, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	c.Created, c.Updated = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	return c, err
}

// ListConversations returns the most recently used conversations.
func (s *Store) ListConversations(ctx context.Context, limit int) ([]Conversation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,title,created,updated FROM chat_conversations ORDER BY updated DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Conversation
	for rows.Next() {
		var c Conversation
		var created, updated int64
		if err := rows.Scan(&c.ID, &c.Title, &created, &updated); err != nil {
			return nil, err
		}
		c.Created, c.Updated = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteConversation removes a conversation and its messages.
func (s *Store) DeleteConversation(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM chat_conversations WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AppendChat appends a message to a conversation (history is append-only),
// assigns its sequence number and bumps the conversation. title, if not
// empty, is set when the conversation has none yet.
func (s *Store) AppendChat(ctx context.Context, convID string, m ChatRow, title string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var seq int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(seq),0)+1 FROM chat_messages WHERE conv_id=?`, convID).Scan(&seq); err != nil {
		return 0, err
	}
	view := string(m.View)
	if view == "" {
		view = "{}"
	}
	if _, err := tx.Exec(`INSERT INTO chat_messages(conv_id,seq,role,raw,view,created,tokens_in,tokens_out) VALUES (?,?,?,?,?,?,?,?)`,
		convID, seq, m.Role, string(m.Raw), view, m.Created.UnixNano(), m.TokensIn, m.TokensOut); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`UPDATE chat_conversations SET updated=?, title=CASE WHEN title='' THEN ? ELSE title END WHERE id=?`,
		m.Created.UnixNano(), title, convID)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotFound
	}
	return seq, tx.Commit()
}

// ChatMessages returns a conversation's messages in order.
func (s *Store) ChatMessages(ctx context.Context, convID string) ([]ChatRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq,role,raw,view,created,tokens_in,tokens_out FROM chat_messages WHERE conv_id=? ORDER BY seq`, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChatRow
	for rows.Next() {
		var m ChatRow
		var raw, view string
		var created int64
		if err := rows.Scan(&m.Seq, &m.Role, &raw, &view, &created, &m.TokensIn, &m.TokensOut); err != nil {
			return nil, err
		}
		if raw != "" {
			m.Raw = json.RawMessage(raw)
		}
		m.View, m.Created = json.RawMessage(view), time.Unix(0, created).UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}

// ChatTokensSince sums the tokens used by chat since a time (for budgeting).
func (s *Store) ChatTokensSince(ctx context.Context, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(tokens_in+tokens_out),0) FROM chat_messages WHERE created>=?`, since.UnixNano()).Scan(&n)
	return n, err
}
