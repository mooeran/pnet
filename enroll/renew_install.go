package enroll

import (
	"crypto/x509"
	"fmt"

	"pnet/pki"
)

// CheckRenewLeafBeforeInstall validates chain, naming triangle, PeerID, and
// optional rename authorization before writing a renewed certificate (§5.2).
func CheckRenewLeafBeforeInstall(bundle *Bundle, localPeerName, localCertSerial, localPeerID string, verifyOpts pki.VerifyOptions) (pki.Identity, *x509.Certificate, error) {
	if bundle == nil {
		return pki.Identity{}, nil, fmt.Errorf("missing bundle")
	}
	result, err := pki.VerifyCertificatePEM([]byte(bundle.CertPEM), verifyOpts)
	if err != nil {
		return pki.Identity{}, nil, fmt.Errorf("renewed certificate: %w", err)
	}
	leaves, err := pki.ParseCertificates([]byte(bundle.CertPEM))
	if err != nil || len(leaves) == 0 {
		return pki.Identity{}, nil, fmt.Errorf("renewed certificate: %w", err)
	}
	leaf := leaves[0]
	leafCN := leaf.Subject.CommonName
	ext := pki.ExtractIdentity(leaf)
	extName := ext.PeerName
	authName := bundle.PeerName
	if leafCN != extName || leafCN != authName {
		return pki.Identity{}, nil, fmt.Errorf("renewed certificate peername mismatch")
	}
	keyPID, err := pki.PeerIDFromPublicKey(leaf.PublicKey)
	if err != nil {
		return pki.Identity{}, nil, err
	}
	extPID := ext.PeerID
	if extPID == "" || extPID != keyPID || extPID != localPeerID {
		return pki.Identity{}, nil, fmt.Errorf("renewed certificate peerid mismatch")
	}
	if authName != localPeerName {
		if bundle.RenameFromPeerName != localPeerName || bundle.RenameFromSerial != localCertSerial {
			return pki.Identity{}, nil, fmt.Errorf("peername rename is not authorized")
		}
	} else if bundle.RenameFromPeerName != "" || bundle.RenameFromSerial != "" {
		return pki.Identity{}, nil, fmt.Errorf("unexpected rename authorization")
	}
	id := result.Identity
	id.PeerName = ext.PeerName
	id.PeerID = ext.PeerID
	id.Groups = ext.Groups
	return id, leaf, nil
}
