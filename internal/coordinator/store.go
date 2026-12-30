package coordinator

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"time"

	_ "modernc.org/sqlite" // Registers the driver.

	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

// schema creates the tables of a new database. Documents are stored as JSON, exactly as
// they were signed.
//
// An invite becomes a member when a node has claimed it, which fills in the last three
// columns. UNIQUE doesn't apply to those that are still NULL.
const schema = `
CREATE TABLE IF NOT EXISTS invites (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL UNIQUE,
	address    TEXT NOT NULL UNIQUE,
	expires    INTEGER NOT NULL,
	invite     TEXT NOT NULL,
	claim      TEXT,
	public_key TEXT UNIQUE,
	token_hash BLOB UNIQUE
) STRICT;

CREATE TABLE IF NOT EXISTS policies (
	version INTEGER PRIMARY KEY,
	policy  TEXT NOT NULL
) STRICT;

-- Many have a copy of a signed invite, so a revoked one must not be accepted again.
CREATE TABLE IF NOT EXISTS revoked (
	id TEXT PRIMARY KEY
) STRICT;
`

// store keeps the state of the mesh in a file.
type store struct {
	db *sql.DB
}

var (
	errTaken   = errors.New("the name or address is already in use")
	errUnknown = errors.New("the invite doesn't exist or has been withdrawn")
	errExpired = errors.New("the invite has expired")
	errUsed    = errors.New("the invite has already been used, or the node is already a member")
	errOld     = errors.New("there is already a policy with this version or a newer one")
	errForgets = errors.New("an earlier policy has revoked members that this one doesn't")
)

func openStore(ctx context.Context, path string) (*store, error) {
	// SQLite would create a file that everybody can read. It gives the others that it needs the same
	// permissions as this one.
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	// Writers take turns from the start of a transaction, so none has to be repeated.
	options := url.Values{"_pragma": {"journal_mode(WAL)", "busy_timeout(5000)"}, "_txlock": {"immediate"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Opaque: url.PathEscape(path), RawQuery: options.Encode()}).String())
	if err != nil {
		return nil, err
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return nil, errors.Join(fmt.Errorf("database %s: %w", path, err), db.Close())
	}
	return &store{db}, nil
}

func (s *store) close() error { return s.db.Close() }

// transaction runs a function whose changes take effect together or not at all.
func (s *store) transaction(ctx context.Context, change func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // Does nothing after a commit.
	if err := change(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// addInvite stores an invite. Its name and address stay taken until it is revoked, even if
// it expires, because the administrator doesn't know whether it was used in time.
func (s *store) addInvite(ctx context.Context, invite membership.Invite, document signed.Document) error {
	encoded, err := json.Marshal(document)
	if err != nil {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var revoked bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM revoked WHERE id = ?)`, invite.ID.String()).Scan(&revoked); err != nil {
			return err
		}
		if revoked {
			return errUnknown
		}
		result, err := tx.ExecContext(ctx, `
			INSERT INTO invites (id, name, address, expires, invite) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`,
			invite.ID.String(), invite.Name, invite.Address.Addr().String(), invite.Expires.Unix(), string(encoded))
		if err != nil {
			return err
		}
		return requireChange(result, errTaken)
	})
}

// claim makes a node the member that an invite is for, and returns the invite. A node may
// repeat this, in case it missed the answer. Then it isn't new any more.
func (s *store) claim(ctx context.Context, admin signed.PublicKey, id membership.ID, claim signed.Document, tokenHash []byte) (
	invite signed.Document, isNew bool, err error,
) {
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		var encodedInvite string
		var expires int64
		var previous sql.NullString
		var usedHash []byte
		err := tx.QueryRowContext(ctx, `SELECT invite, expires, claim, token_hash FROM invites WHERE id = ?`, id.String()).
			Scan(&encodedInvite, &expires, &previous, &usedHash)
		if errors.Is(err, sql.ErrNoRows) {
			return errUnknown
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(encodedInvite), &invite); err != nil {
			return err
		}
		member, err := membership.Membership{Invite: invite, Claim: claim}.Verify(admin)
		if err != nil {
			return errUnknown
		}
		if previous.Valid {
			// A retry must agree on post-quantum support as well as the node's key.
			var original signed.Document
			if err := json.Unmarshal([]byte(previous.String), &original); err != nil {
				return err
			}
			if original.Equal(claim) && string(usedHash) == string(tokenHash) {
				return nil
			}
			return errUsed
		}
		if time.Now().Unix() >= expires {
			return errExpired
		}
		encodedClaim, err := json.Marshal(claim)
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE OR IGNORE invites SET claim = ?, public_key = ?, token_hash = ? WHERE id = ?`,
			string(encodedClaim), member.PublicKey.String(), tokenHash, id.String())
		if err != nil {
			return err
		}
		isNew = true
		return requireChange(result, errUsed)
	})
	return invite, isNew, err
}

// invites returns all invites that haven't been revoked, in the order in which they were added.
func (s *store) invites(ctx context.Context) ([]signed.Document, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT invite FROM invites ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []signed.Document
	for rows.Next() {
		var encoded string
		var invite signed.Document
		if err := rows.Scan(&encoded); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(encoded), &invite); err != nil {
			return nil, err
		}
		all = append(all, invite)
	}
	return all, rows.Err()
}

// setPolicy stores a policy that is newer than all others, and removes the members that it
// revokes. It has to include all earlier revocations, because nodes only get to see the
// newest policy.
func (s *store) setPolicy(ctx context.Context, version uint64, revoked []membership.ID, document signed.Document) error {
	encoded, err := json.Marshal(document)
	if err != nil {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if err := checkForgotten(ctx, tx, revoked); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `
			INSERT INTO policies (version, policy) SELECT ?, ?
			WHERE NOT EXISTS (SELECT 1 FROM policies WHERE version >= ?)`,
			version, string(encoded), version)
		if err != nil {
			return err
		}
		if err := requireChange(result, errOld); err != nil {
			return err
		}
		for _, id := range revoked {
			if _, err := tx.ExecContext(ctx, `DELETE FROM invites WHERE id = ?`, id.String()); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO revoked (id) VALUES (?)`, id.String()); err != nil {
				return err
			}
		}
		return nil
	})
}

// checkForgotten looks for members that were revoked before, but aren't on a new list.
func checkForgotten(ctx context.Context, tx *sql.Tx, revoked []membership.ID) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM revoked`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var text string
		var id membership.ID
		if err := rows.Scan(&text); err != nil {
			return err
		}
		if err := id.UnmarshalText([]byte(text)); err != nil {
			return err
		}
		if !slices.Contains(revoked, id) {
			return errForgets
		}
	}
	return rows.Err()
}

func requireChange(result sql.Result, otherwise error) error {
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return otherwise
	}
	return nil
}

// login is a member that has identified itself with its token.
type login struct {
	id        membership.ID
	name      string
	publicKey noise.PublicKey
}

// memberByToken returns the member that a token belongs to.
func (s *store) memberByToken(ctx context.Context, tokenHash []byte) (login, error) {
	var m login
	var id, publicKey string
	err := s.db.QueryRowContext(ctx, `SELECT id, name, public_key FROM invites WHERE token_hash = ?`, tokenHash).
		Scan(&id, &m.name, &publicKey)
	if errors.Is(err, sql.ErrNoRows) {
		return login{}, errUnknown
	}
	err = errors.Join(err, m.id.UnmarshalText([]byte(id)), m.publicKey.UnmarshalText([]byte(publicKey)))
	return m, err
}

// member is a membership with its ID, which saves checking the signature to find it out.
type member struct {
	id membership.ID
	membership.Membership
}

// members returns all members, in the order in which they were invited.
func (s *store) members(ctx context.Context) ([]member, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, invite, claim FROM invites WHERE claim IS NOT NULL ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []member
	for rows.Next() {
		var id, invite, claim string
		if err := rows.Scan(&id, &invite, &claim); err != nil {
			return nil, err
		}
		var m member
		if err := errors.Join(
			m.id.UnmarshalText([]byte(id)),
			json.Unmarshal([]byte(invite), &m.Invite),
			json.Unmarshal([]byte(claim), &m.Claim),
		); err != nil {
			return nil, err
		}
		all = append(all, m)
	}
	return all, rows.Err()
}

// policy returns the newest policy, or nil if there is none.
func (s *store) policy(ctx context.Context) (*signed.Document, error) {
	var encoded string
	err := s.db.QueryRowContext(ctx, `SELECT policy FROM policies ORDER BY version DESC LIMIT 1`).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	document := new(signed.Document)
	return document, json.Unmarshal([]byte(encoded), document)
}
