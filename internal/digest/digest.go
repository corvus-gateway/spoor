// Package digest hashes files with the algorithms package managers use.
package digest

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
)

// New returns a hash for an algorithm name: md5, sha1, sha224, sha256,
// sha384, sha512.
func New(algo string) (hash.Hash, error) {
	switch algo {
	case "md5":
		return md5.New(), nil
	case "sha1":
		return sha1.New(), nil
	case "sha224":
		return sha256.New224(), nil
	case "sha256":
		return sha256.New(), nil
	case "sha384":
		return sha512.New384(), nil
	case "sha512":
		return sha512.New(), nil
	}
	return nil, fmt.Errorf("unsupported digest %q", algo)
}

// Reader hashes everything r yields and returns lowercase hex.
func Reader(algo string, r io.Reader) (string, error) {
	h, err := New(algo)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Multi hashes r once with several algorithms.
func Multi(r io.Reader, algos ...string) (map[string]string, error) {
	hs := make([]hash.Hash, len(algos))
	ws := make([]io.Writer, len(algos))
	for i, a := range algos {
		h, err := New(a)
		if err != nil {
			return nil, err
		}
		hs[i], ws[i] = h, h
	}
	if _, err := io.Copy(io.MultiWriter(ws...), r); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(algos))
	for i, a := range algos {
		out[a] = hex.EncodeToString(hs[i].Sum(nil))
	}
	return out, nil
}
