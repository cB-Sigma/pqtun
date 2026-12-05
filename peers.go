package pqtun

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"
)

// Peers is a set of allowed fingerprints, each with an optional name for logs.
type Peers map[Fingerprint]string

// ParsePeers reads a peers file: one fingerprint per line, optionally followed
// by a name; blank lines and text after '#' are ignored.
//
//	pq1abc...   gateway-17   # the pump house
func ParsePeers(data []byte) (Peers, error) {
	peers := Peers{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		fp, err := ParseFingerprint(fields[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		peers[fp] = strings.Join(fields[1:], " ")
	}
	return peers, sc.Err()
}

// PeersFile is a peers file read again for every connection, so peers can
// be added or removed without a restart. New connections see the change;
// connections already open are not dropped.
//
// It fails closed: if the file is missing, unreadable or does not parse, no
// peer is allowed until it is fixed. (A file of a few lines costs little to
// read; comparing modification times instead would miss edits that keep the
// time and the size, and every fingerprint has the same length.)
type PeersFile struct {
	path string
}

// OpenPeersFile reads path once and fails if it is missing or malformed.
func OpenPeersFile(path string) (*PeersFile, error) {
	pf := &PeersFile{path: path}
	if _, err := pf.Peers(); err != nil {
		return nil, err
	}
	return pf, nil
}

// Peers reads and parses the file. On any error it returns no peers.
func (pf *PeersFile) Peers() (Peers, error) {
	data, err := os.ReadFile(pf.path)
	if err != nil {
		return Peers{}, err
	}
	peers, err := ParsePeers(data)
	if err != nil {
		return Peers{}, fmt.Errorf("%s: %w", pf.path, err)
	}
	return peers, nil
}
