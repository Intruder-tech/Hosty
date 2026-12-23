package identity

import (
	"context"
	"errors"
	"net/netip"

	"github.com/jackc/pgx/v5"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/audit"
)

// Security events recorded in the platform audit log. Changes of
// authentication state are appended inside the transaction that makes them
// where one exists; other events are recorded right after, and a failure to
// record is logged at error level.

func adminEvent(ses Session, action, outcome string, ip netip.Addr, details map[string]string) audit.Entry {
	if details == nil {
		details = map[string]string{}
	}
	if ses.ID != "" {
		details["session_id"] = ses.ID
	}
	return audit.Entry{
		ActorType: audit.ActorPlatformAdmin, ActorID: ses.AdminID,
		Action: action, Outcome: outcome,
		TargetType: "platform_admin", TargetID: ses.AdminID,
		IP: ipString(ip), Details: details,
	}
}

func ipString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

// record appends an event in its own transaction (the recorder logs
// failures).
func (s *Service) record(ctx context.Context, e audit.Entry) {
	_ = s.audit.Record(ctx, e)
}

// appendTx appends an event inside tx.
func appendTx(ctx context.Context, tx pgx.Tx, e audit.Entry) error {
	_, err := audit.Append(ctx, tx, e)
	return err
}

// AdminID returns the id of the admin with this email (for operator tools).
func AdminID(ctx context.Context, db Execer, email string) (string, error) {
	var id string
	err := db.QueryRow(ctx, `SELECT id::text FROM platform_admins WHERE email = $1`, NormalizeEmail(email)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrAdminNotFound
	}
	return id, err
}
