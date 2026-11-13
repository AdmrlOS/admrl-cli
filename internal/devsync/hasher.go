package devsync

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
)

type hasher struct{ hash.Hash }

func newHasher() hasher { return hasher{sha256.New()} }

func (h hasher) Sum() string { return hex.EncodeToString(h.Hash.Sum(nil)) }
