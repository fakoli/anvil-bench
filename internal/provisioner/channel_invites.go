package provisioner

import (
	"context"
	"regexp"
	"strings"
	"time"
)

const indefiniteExpiry int64 = 253402300799 // Last second representable by RFC 3339.

var channelName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// A named channel invitation never adds a bench collaborator or mints a runtime link.
func (s *AdminSocketServer) inviteChannel(ctx context.Context, req AdminRequest, ttl int) AdminResponse {
	reject := func(code string) AdminResponse {
		return AdminResponse{Action: "create_invite", Error: code, Message: "Unable to grant channel access"}
	}
	if req.Actor == "" || !channelName.MatchString(req.ChannelID) || req.Username == "" || req.MaxUses != 0 {
		return reject("invalid_request")
	}
	store := s.provisioner.cfg.Store.DB()
	var recipient string
	err := store.QueryRowContext(ctx, `SELECT CASE WHEN count(*)=1 THEN min(principal_id) ELSE '' END FROM principals WHERE username=? AND disabled=0 AND EXISTS (
 SELECT 1 FROM grants WHERE principal_id=principals.principal_id AND service='bench')`, req.Username).Scan(&recipient)
	if err != nil {
		return reject("internal_error")
	}
	if recipient == "" || recipient == req.Actor {
		return reject("invalid_request")
	}
	id, err := randomHexID("channel-", 12)
	if err != nil {
		return reject("internal_error")
	}
	now := s.provisioner.now().UTC()
	if req.ChannelAccess == "" {
		req.ChannelAccess = "agents"
	} // Clients predating access levels.
	if req.ChannelAccess != "agents" && req.ChannelAccess != "post" && req.ChannelAccess != "read" {
		return reject("invalid_request")
	}
	var until time.Time
	switch {
	case req.ChannelExpiry == "":
		if ttl == 0 {
			ttl = defaultInviteTTLSeconds
		}
		if ttl < 60 || ttl > 30*86400 {
			return reject("invalid_request")
		}
		until = now.Add(time.Duration(ttl) * time.Second)
	case ttl != 0:
		return reject("invalid_request")
	case req.ChannelExpiry == "never":
		until = time.Unix(indefiniteExpiry, 0).UTC()
	default:
		until, err = time.Parse(time.RFC3339, req.ChannelExpiry)
		if err != nil || until.Unix() <= now.Unix() || until.Unix() >= indefiniteExpiry {
			return reject("invalid_request")
		}
		until = until.UTC()
	}
	var created int64
	err = store.QueryRowContext(ctx, `INSERT INTO channel_invites(invite_id,sandbox_id,channel_id,principal_id,created_at,expires_at,channel_access)
    VALUES(?,?,?,?,?,?,?) ON CONFLICT(sandbox_id,channel_id,principal_id)
    DO UPDATE SET expires_at=excluded.expires_at, channel_access=excluded.channel_access
    RETURNING invite_id,created_at`, id, req.SandboxID, req.ChannelID, recipient, now.Unix(), until.Unix(), req.ChannelAccess).Scan(&id, &created)
	if err != nil {
		return reject("internal_error")
	}
	s.provisioner.recordAudit(ctx, req.Actor, "channel_invite", req.SandboxID, "ok", map[string]any{"invite_id": id, "channel": req.ChannelID, "access": req.ChannelAccess, "expires_at": until.Unix()})
	return AdminResponse{OK: true, Action: "create_invite", Invite: &AdminInviteRecord{InviteID: id, SandboxID: req.SandboxID, ChannelID: req.ChannelID, Recipient: req.Username, ChannelAccess: req.ChannelAccess, UntilRevoked: until.Unix() == indefiniteExpiry, CreatedAt: time.Unix(created, 0).UTC(), ExpiresAt: until, Outgoing: true}}
}

func (s *AdminSocketServer) channelInvites(ctx context.Context, principal string) ([]AdminInviteRecord, error) {
	if principal == "" {
		return nil, nil
	}
	rows, err := s.provisioner.cfg.Store.DB().QueryContext(ctx, `SELECT i.invite_id,i.sandbox_id,i.channel_id,u.username,o.username,i.created_at,i.expires_at,i.channel_access,b.owner_principal=?
    FROM channel_invites i JOIN benches b ON b.sandbox_id=i.sandbox_id JOIN principals u ON u.principal_id=i.principal_id
    JOIN principals o ON o.principal_id=b.owner_principal
    WHERE (i.principal_id=? OR b.owner_principal=?) AND i.expires_at>? AND u.disabled=0 AND o.disabled=0 AND b.phase<>?
    AND EXISTS (SELECT 1 FROM grants WHERE principal_id=u.principal_id AND service='bench')
    ORDER BY i.created_at DESC`, principal, principal, principal, s.provisioner.now().Unix(), PhaseRevoked)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []AdminInviteRecord
	for rows.Next() {
		var grant AdminInviteRecord
		var start, end int64
		if err := rows.Scan(&grant.InviteID, &grant.SandboxID, &grant.ChannelID, &grant.Recipient, &grant.OwnerUsername, &start, &end, &grant.ChannelAccess, &grant.Outgoing); err != nil {
			return nil, err
		}
		grant.UntilRevoked = end == indefiniteExpiry
		grant.CreatedAt = time.Unix(start, 0).UTC()
		grant.ExpiresAt = time.Unix(end, 0).UTC()
		result = append(result, grant)
	}
	return result, rows.Err()
}

func (s *AdminSocketServer) revokeChannelInvite(ctx context.Context, req AdminRequest) AdminResponse {
	resp := AdminResponse{Action: "revoke_invite", Error: "forbidden"}
	if req.Actor == "" || !strings.HasPrefix(req.InviteID, "channel-") {
		return resp
	}
	var sandbox string
	err := s.provisioner.cfg.Store.DB().QueryRowContext(ctx, `DELETE FROM channel_invites WHERE invite_id=? AND sandbox_id IN
    (SELECT sandbox_id FROM benches WHERE owner_principal=?) AND (?='' OR sandbox_id=?) RETURNING sandbox_id`, req.InviteID, req.Actor, req.SandboxID, req.SandboxID).Scan(&sandbox)
	if err != nil {
		return resp
	}
	s.provisioner.recordAudit(ctx, req.Actor, "revoke_channel_invite", sandbox, "ok", map[string]any{"invite_id": req.InviteID})
	return AdminResponse{OK: true, Action: "revoke_invite"}
}

// channelParticipants is for roster cleanup only. A channel grant never confers bench access.
func (s *AdminSocketServer) channelParticipants(ctx context.Context, sandboxID, channelID string) ([]string, error) {
	rows, err := s.provisioner.cfg.Store.DB().QueryContext(ctx, `SELECT principal_id FROM principals
	WHERE disabled=0 AND EXISTS (SELECT 1 FROM grants WHERE principal_id=principals.principal_id AND service='bench')
    AND principal_id IN (
	SELECT principal_id FROM bench_collaborators WHERE sandbox_id=?
	UNION SELECT principal_id FROM channel_invites WHERE sandbox_id=? AND channel_id=? AND channel_access='agents' AND expires_at>?)`,
		sandboxID, sandboxID, channelID, s.provisioner.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var participants []string
	for rows.Next() {
		var principal string
		if err := rows.Scan(&principal); err != nil {
			return nil, err
		}
		participants = append(participants, principal)
	}
	return participants, rows.Err()
}
