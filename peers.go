package pqtun

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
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

// PeersFile is a peers file read again whenever it changes, so peers can be
// added or removed without a restart. New connections see the change;
// connections already open are not dropped.
type PeersFile struct {
	path string

	mu      sync.Mutex
	modTime time.Time
	size    int64
	peers   Peers
}

// OpenPeersFile reads path once and fails if it is missing or malformed.
func OpenPeersFile(path string) (*PeersFile, error) {
	pf := &PeersFile{path: path}
	if _, err := pf.Peers(); err != nil {
		return nil, err
	}
	return pf, nil
}

// Peers returns the current set. If the file changed and no longer parses,
// the error is returned and the last good set is kept for the next call.
func (pf *PeersFile) Peers() (Peers, error) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	st, err := os.Stat(pf.path)
	if err != nil {
		return pf.peers, err
	}
	if pf.peers != nil && st.ModTime().Equal(pf.modTime) && st.Size() == pf.size {
		return pf.peers, nil
	}
	data, err := os.ReadFile(pf.path)
	if err != nil {
		return pf.peers, err
	}
	peers, err := ParsePeers(data)
	if err != nil {
		return pf.peers, fmt.Errorf("%s: %w", pf.path, err)
	}
	pf.peers, pf.modTime, pf.size = peers, st.ModTime(), st.Size()
	return peers, nil
}
