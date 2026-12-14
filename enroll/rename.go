package enroll

import (
	"fmt"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const crlReasonPeerNameRename = "peername-rename"

func reservedConfigPeerName(name string) bool {
	switch name {
	case "_acl", "_groups":
		return true
	default:
		return false
	}
}

func (n *NodeRecord) hasRenameSupersededSerial(serial string) bool {
	for _, s := range n.RenameSupersededSerials {
		if s == serial {
			return true
		}
	}
	return false
}

func (n *NodeRecord) addRenameSupersededSerial(serial string) {
	if n.hasRenameSupersededSerial(serial) {
		return
	}
	n.RenameSupersededSerials = append(n.RenameSupersededSerials, serial)
}

func (s *Server) validateRenameSourcePeerName(old string) error {
	if old == s.opts.ServerPeerName {
		return fmt.Errorf("%w: cannot rename the enroll server identity", ErrInvalid)
	}
	if reservedConfigPeerName(old) {
		return fmt.Errorf("%w: peername %q is reserved for config layout", ErrInvalid, old)
	}
	return nil
}

func (s *Server) validateRenamePeerName(peerName string) error {
	if strings.ContainsAny(peerName, `/\`) || strings.Contains(peerName, "..") {
		return fmt.Errorf("%w: peername %q contains path characters", ErrInvalid, peerName)
	}
	if !s.namePattern.MatchString(peerName) {
		return fmt.Errorf("%w: peername %q does not match %s", ErrInvalid, peerName, s.namePattern.String())
	}
	if peerName == s.opts.ServerPeerName {
		return fmt.Errorf("%w: peername %q is reserved", ErrInvalid, peerName)
	}
	if reservedConfigPeerName(peerName) {
		return fmt.Errorf("%w: peername %q is reserved for config layout", ErrInvalid, peerName)
	}
	return nil
}

func (s *Server) renameTargetNameConflictLocked(peerName, peerID string, now time.Time) bool {
	if s.state.Nodes[peerName] != nil {
		return true
	}
	for _, p := range s.state.Pending {
		if p == nil || p.Status != StatusPending || !now.Before(p.ExpiresAt) {
			continue
		}
		if p.PeerName == peerName && p.PeerID != peerID {
			return true
		}
	}
	return s.externalNameConflictLocked(peerName, peerID)
}

func (s *Server) findRenewRecordLocked(oldCN, serial, peerID string) *NodeRecord {
	if rec := s.state.Nodes[oldCN]; rec != nil && rec.Status == NodeActive && rec.PeerID == peerID {
		if rec.hasSerial(serial) || rec.hasSupersededSerial(serial) {
			return rec
		}
	}
	var match *NodeRecord
	for _, rec := range s.state.Nodes {
		if rec == nil || rec.Status != NodeActive || rec.PeerID != peerID {
			continue
		}
		if !rec.hasSerial(serial) && !rec.hasSupersededSerial(serial) {
			continue
		}
		if match != nil {
			return nil
		}
		match = rec
	}
	return match
}

func (s *Server) supersedeActiveCertsForRenameLocked(record *NodeRecord, now time.Time) int {
	record.SupersededCerts = pruneCerts(record.SupersededCerts, now)
	active := pruneCerts(record.Certs, now)
	for _, c := range active {
		s.appendRevokedUniqueLocked(RevokedEntry{
			Serial:    c.Serial,
			PeerName:  record.PeerName,
			RevokedAt: now,
			NotAfter:  c.NotAfter,
			Reason:    crlReasonPeerNameRename,
		})
		record.addRenameSupersededSerial(c.Serial)
		if !record.hasSupersededSerial(c.Serial) {
			record.SupersededCerts = append(record.SupersededCerts, c)
		}
	}
	record.Certs = nil
	return len(active)
}

func (s *Server) trackSupersededCertsForRenameLocked(record *NodeRecord, now time.Time) {
	for _, c := range pruneCerts(record.SupersededCerts, now) {
		if s.isSerialRevokedOutsideSupersedeLocked(c.Serial) {
			continue
		}
		record.addRenameSupersededSerial(c.Serial)
	}
}

// RenamePeer migrates an active enrolled node to a new peername (same PeerID).
func (s *Server) RenamePeer(old, new string) (*NodeRecord, error) {
	old = strings.TrimSpace(old)
	new = strings.TrimSpace(new)
	if old == "" || new == "" {
		return nil, fmt.Errorf("%w: peername is required", ErrInvalid)
	}
	if err := s.validateRenamePeerName(new); err != nil {
		return nil, err
	}
	if err := s.validateRenameSourcePeerName(old); err != nil {
		return nil, err
	}
	now := s.now()
	s.mu.Lock()

	if old == new {
		record := s.state.Nodes[old]
		if record == nil {
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: node %q", ErrNotFound, old)
		}
		if record.Status != NodeActive {
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: node %q is %s", ErrConflict, old, record.Status)
		}
		out := cloneNodeRecord(record)
		s.mu.Unlock()
		return &out, nil
	}

	record := s.state.Nodes[old]
	if record == nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: node %q", ErrNotFound, old)
	}
	if record.Status != NodeActive {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: node %q is %s", ErrConflict, old, record.Status)
	}
	for _, c := range record.Certs {
		if !c.NotAfter.After(now) {
			continue
		}
		if s.isSerialRevokedOutsideSupersedeLocked(c.Serial) {
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: certificate %s for %q is already revoked", ErrConflict, c.Serial, old)
		}
	}
	if s.renameTargetNameConflictLocked(new, record.PeerID, now) {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: peername %q is already in use", ErrConflict, new)
	}

	previous := s.state.clone()
	previousCRL := s.currentCRL

	s.supersedeActiveCertsForRenameLocked(record, now)
	s.trackSupersededCertsForRenameLocked(record, now)
	record.PeerName = new
	delete(s.state.Nodes, old)
	s.state.Nodes[new] = record
	record.UpdatedAt = now

	var (
		sess      NodeConfigRenameHandle
		fileMoved bool
		snapshot  FileSnapshot
		beginErr  error
	)
	if s.opts.NodeConfigRenamer != nil {
		sess, fileMoved, snapshot, beginErr = s.opts.NodeConfigRenamer.Begin(old, new)
	}
	if beginErr != nil {
		s.state = previous
		s.currentCRL = previousCRL
		if fileMoved && sess != nil && s.opts.NodeConfigRenamer != nil {
			beginErr = s.finishRenameRollback(sess, true, snapshot, old, new, beginErr)
		} else if sess != nil && s.opts.NodeConfigRenamer != nil {
			s.opts.NodeConfigRenamer.Close(sess)
		}
		s.mu.Unlock()
		return nil, beginErr
	}

	crl, err := s.regenerateCRLLocked(now)
	if err != nil {
		s.state = previous
		s.currentCRL = previousCRL
		err = s.finishRenameRollback(sess, fileMoved, snapshot, old, new, err)
		s.mu.Unlock()
		return nil, err
	}
	if err := s.saveLocked(); err != nil {
		s.state = previous
		s.currentCRL = previousCRL
		err = s.finishRenameRollback(sess, fileMoved, snapshot, old, new, err)
		s.mu.Unlock()
		return nil, err
	}
	if s.opts.NodeConfigRenamer != nil && sess != nil {
		s.opts.NodeConfigRenamer.Commit(sess)
		s.opts.NodeConfigRenamer.Close(sess)
	}
	out := cloneNodeRecord(record)
	s.mu.Unlock()
	s.publishCRL(crl)
	log.WithFields(log.Fields{"old": old, "new": new, "peerid": record.PeerID}).Info("enroll: node renamed")
	return &out, nil
}

func (s *Server) finishRenameRollback(sess NodeConfigRenameHandle, fileMoved bool, snap FileSnapshot, old, new string, cause error) error {
	report := RenameRollbackReport{
		FileMoved:      fileMoved,
		SnapshotSHA256: snapshotHex(snap),
	}
	if fileMoved && sess != nil && s.opts.NodeConfigRenamer != nil {
		rev, fin, rbErr := s.opts.NodeConfigRenamer.Rollback(sess, snap)
		report.ReverseMoved = rev
		report.RollbackFinished = fin
		digest := s.opts.NodeConfigRenamer.LayoutDigest(sess, snap)
		report.OldYAMLExists = digest.OldExists
		report.NewYAMLExists = digest.NewExists
		report.OldYAMLSHA256 = digest.OldSHA256
		report.NewYAMLSHA256 = digest.NewSHA256
		s.opts.NodeConfigRenamer.Close(sess)
		if rbErr != nil && cause != nil {
			cause = fmt.Errorf("%w (rollback: %v)", cause, rbErr)
		} else if rbErr != nil {
			cause = rbErr
		}
	} else if sess != nil && s.opts.NodeConfigRenamer != nil {
		digest := s.opts.NodeConfigRenamer.LayoutDigest(sess, snap)
		report.OldYAMLExists = digest.OldExists
		report.NewYAMLExists = digest.NewExists
		report.OldYAMLSHA256 = digest.OldSHA256
		report.NewYAMLSHA256 = digest.NewSHA256
		s.opts.NodeConfigRenamer.Close(sess)
	}
	if cause == nil {
		return nil
	}
	return &RenamePeerError{Cause: cause, Report: report}
}
