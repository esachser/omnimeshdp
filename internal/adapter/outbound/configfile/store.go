// SPDX-License-Identifier: GPL-3.0-or-later

// Package configfile saves the node's configuration in a file that only the agent's
// user and administrators can change.
//
// The file decides which traffic is allowed and where it goes. It is not signed or
// encrypted: whoever can change files as the agent's user can change the agent itself.
package configfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
	"google.golang.org/protobuf/encoding/protojson"
)

var _ outbound.ConfigStore = (*Store)(nil)

// formatVersion changes when older agents could not read the file correctly.
const formatVersion = 1

// maxFileSize protects the agent from a file that cannot be its own.
const maxFileSize = 512 << 20

// header is the first line of the file. The configuration follows on the second line,
// where nothing encodes it again after it was hashed.
type header struct {
	Format       int       `json:"format"`
	NodeID       string    `json:"node_id"`
	ControlPlane string    `json:"control_plane"`
	CurrentAt    time.Time `json:"current_at"`
	// SHA256 is the hash of the configuration, to notice a damaged file. It does not
	// protect against someone who may write the file.
	SHA256 string `json:"sha256"`
}

// Store is a ConfigStore in one file.
type Store struct {
	path string
}

// NewStore returns a Store for the file at path, or at DefaultPath if path is empty.
func NewStore(path string) *Store {
	if path == "" {
		path = DefaultPath()
	}
	return &Store{path: path}
}

// Path returns where the configuration is saved.
func (s *Store) Path() string { return s.path }

// Save replaces the file in one step, so that a crash leaves either the old or the new
// one.
func (s *Store) Save(config outbound.SavedConfig) error {
	content, err := protojson.Marshal(config.Config)
	if err != nil {
		return fmt.Errorf("encode configuration: %w", err)
	}
	data, err := json.Marshal(header{
		Format:       formatVersion,
		NodeID:       config.NodeID,
		ControlPlane: config.ControlPlane,
		CurrentAt:    config.CurrentAt.UTC(),
		SHA256:       hash(content),
	})
	if err != nil {
		return fmt.Errorf("encode saved configuration: %w", err)
	}
	data = append(data, '\n')
	data = append(data, content...)

	dir := filepath.Dir(s.path)
	if err := makePrivateDir(dir); err != nil {
		return fmt.Errorf("create directory for the saved configuration: %w", err)
	}
	tmp, err := createPrivate(dir, filepath.Base(s.path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create saved configuration: %w", err)
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), s.path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("write saved configuration: %w", err)
	}
	return nil
}

// Load reads the file, unless someone other than the agent's user and administrators
// could have written it.
func (s *Store) Load() (outbound.SavedConfig, error) {
	f, err := os.Open(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return outbound.SavedConfig{}, fmt.Errorf("%w at %s", domain.ErrNoSavedConfig, s.path)
	}
	if err != nil {
		return outbound.SavedConfig{}, s.unusable(err)
	}
	defer f.Close()
	// The open file is checked, not its path, so it cannot be exchanged in between.
	info, err := f.Stat()
	if err != nil {
		return outbound.SavedConfig{}, s.unusable(err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return outbound.SavedConfig{}, s.unusable(errors.New("it is not a file written by the agent"))
	}
	if err := checkPrivate(f); err != nil {
		return outbound.SavedConfig{}, s.unusable(err)
	}

	data, err := io.ReadAll(f)
	if err != nil {
		return outbound.SavedConfig{}, s.unusable(err)
	}
	first, content, _ := bytes.Cut(data, []byte{'\n'})
	var head header
	if err := json.Unmarshal(first, &head); err != nil {
		return outbound.SavedConfig{}, s.unusable(fmt.Errorf("it is damaged: %w", err))
	}
	if head.Format != formatVersion {
		return outbound.SavedConfig{}, s.unusable(fmt.Errorf("format %d is not supported", head.Format))
	}
	if hash(content) != head.SHA256 {
		return outbound.SavedConfig{}, s.unusable(errors.New("it is damaged: the checksum does not match"))
	}
	// A field this version does not know could be a restriction, so it is an error.
	config := &omnimeshv1.ScopeSnapshot{}
	if err := protojson.Unmarshal(content, config); err != nil {
		return outbound.SavedConfig{}, s.unusable(err)
	}
	return outbound.SavedConfig{
		NodeID:       head.NodeID,
		ControlPlane: head.ControlPlane,
		CurrentAt:    head.CurrentAt,
		Config:       config,
	}, nil
}

// Remove deletes the file, if there is one.
func (s *Store) Remove() error {
	if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove saved configuration: %w", err)
	}
	return nil
}

func (s *Store) unusable(reason error) error {
	return fmt.Errorf("%w: %s: %w", domain.ErrSavedConfigUnusable, s.path, reason)
}

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
