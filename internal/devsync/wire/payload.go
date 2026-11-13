package wire

import "time"

// Session modes (Hello.Mode).
const (
	ModeDev   = "dev"   // developer session: mounts, hold, run
	ModeFiles = "files" // file upload into a configured volume, no session
)

// Error codes (Error.Code).
const (
	CodeBusy           = "busy"
	CodeDenied         = "denied"
	CodeInvalidMount   = "invalid_mount"
	CodeVolumeConflict = "volume_conflict"
	CodeTransition     = "transition"
	CodeMissingBlob    = "missing_blob"
	CodeNotManaged     = "not_managed"
	CodeSymlinkEscape  = "symlink_escape"
	CodeENOSPC         = "enospc"
	CodeCaseCollision  = "case_collision"
	CodeExpired        = "expired"
	CodeNoWorkload     = "no_workload"
	CodeNotListening   = "not_listening"
)

// Entry kinds (Entry.Kind).
const (
	KindFile    = "f"
	KindDir     = "d"
	KindSymlink = "l"
)

// Apply operations (Op.Op).
const (
	OpPut     = "put"
	OpDelete  = "delete"
	OpSymlink = "symlink"
)

// EmptyFileSHA256 is the hex SHA-256 of zero bytes. Empty files are sent as
// put ops with this hash and no blob.
const EmptyFileSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// Hello opens every connection (reconnects included). C2S.
type Hello struct {
	Session        string       `json:"session" cbor:"0,keyasint,omitempty"`
	Mode           string       `json:"mode" cbor:"1,keyasint,omitempty"`
	UserHint       string       `json:"user_hint,omitempty" cbor:"2,keyasint,omitempty"` // display only
	Mounts         []HelloMount `json:"mounts,omitempty" cbor:"3,keyasint,omitempty"`
	TTLSeconds     int          `json:"ttl_s,omitempty" cbor:"4,keyasint,omitempty"`
	MaxLifeSeconds int          `json:"max_life_s,omitempty" cbor:"5,keyasint,omitempty"`
	Restart        string       `json:"restart,omitempty" cbor:"6,keyasint,omitempty"` // see ParseRestart
	Image          string       `json:"image,omitempty" cbor:"7,keyasint,omitempty"`
	// Service selects the service of a multi-service set; empty for a
	// single-service workload.
	Service string `json:"service,omitempty" cbor:"8,keyasint,omitempty"`
}

// HelloMount is one requested mount. Dest is an absolute container path in
// dev mode and "volume:<name>" in files mode.
type HelloMount struct {
	Dest      string `json:"dest" cbor:"0,keyasint,omitempty"`
	LocalHint string `json:"local_hint,omitempty" cbor:"1,keyasint,omitempty"` // display only
}

// Ready answers Hello. S2C.
type Ready struct {
	Session   string          `json:"session" cbor:"0,keyasint,omitempty"`
	Expires   time.Time       `json:"expires" cbor:"1,keyasint,omitempty"`
	Restarted bool            `json:"restarted,omitempty" cbor:"2,keyasint,omitempty"`
	DeviceID  string          `json:"device_id,omitempty" cbor:"3,keyasint,omitempty"`
	Manifests []MountManifest `json:"manifests,omitempty" cbor:"4,keyasint,omitempty"`
}

// MountManifest is the hash (see ManifestHash) of the last manifest the
// device applied for a mount.
type MountManifest struct {
	Mount  string `json:"mount" cbor:"0,keyasint,omitempty"`
	SHA256 string `json:"sha256" cbor:"1,keyasint,omitempty"`
}

// Manifest is the full listing of one mount, possibly in several parts:
// Partial is true on all but the last. C2S.
type Manifest struct {
	Mount   string  `json:"mount" cbor:"0,keyasint,omitempty"`
	Entries []Entry `json:"entries,omitempty" cbor:"1,keyasint,omitempty"`
	Partial bool    `json:"partial,omitempty" cbor:"2,keyasint,omitempty"`
}

// Entry is one path in a manifest. Kind is KindFile, KindDir or KindSymlink.
type Entry struct {
	Path   string `json:"path" cbor:"0,keyasint,omitempty"`
	Kind   string `json:"kind" cbor:"1,keyasint,omitempty"`
	Exec   bool   `json:"exec,omitempty" cbor:"2,keyasint,omitempty"`
	Size   int64  `json:"size,omitempty" cbor:"3,keyasint,omitempty"`
	SHA256 string `json:"sha256,omitempty" cbor:"4,keyasint,omitempty"`
	Target string `json:"target,omitempty" cbor:"5,keyasint,omitempty"`
}

// Need lists the objects the device does not hold. S2C.
type Need struct {
	Mount  string   `json:"mount" cbor:"0,keyasint,omitempty"`
	Hashes []string `json:"hashes,omitempty" cbor:"1,keyasint,omitempty"`
	// Last marks the final NEED for a MANIFEST. The device answers a manifest
	// with one or more NEED frames (each within MaxPayload) and sets Last on
	// the final one, which may carry no hashes; the client streams BLOBs only
	// after Last.
	Last bool `json:"last,omitempty" cbor:"2,keyasint,omitempty"`
}

// Blob carries a piece of an object of up to BlobPiece bytes. C2S.
type Blob struct {
	Hash   string `json:"hash" cbor:"0,keyasint,omitempty"`
	Offset int64  `json:"offset,omitempty" cbor:"1,keyasint,omitempty"`
	Data   []byte `json:"data,omitempty" cbor:"2,keyasint,omitempty"`
	Last   bool   `json:"last,omitempty" cbor:"3,keyasint,omitempty"`
}

// Apply is one batch of operations on a mount. C2S.
type Apply struct {
	Mount   string `json:"mount" cbor:"0,keyasint,omitempty"`
	Batch   uint64 `json:"batch,omitempty" cbor:"1,keyasint,omitempty"`
	Ops     []Op   `json:"ops,omitempty" cbor:"2,keyasint,omitempty"`
	Restart string `json:"restart,omitempty" cbor:"3,keyasint,omitempty"` // overrides the session policy for this batch
}

// Op is one apply operation (OpPut, OpDelete, OpSymlink).
type Op struct {
	Op        string `json:"op" cbor:"0,keyasint,omitempty"`
	Path      string `json:"path" cbor:"1,keyasint,omitempty"`
	Hash      string `json:"hash,omitempty" cbor:"2,keyasint,omitempty"`
	Exec      bool   `json:"exec,omitempty" cbor:"3,keyasint,omitempty"`
	Target    string `json:"target,omitempty" cbor:"4,keyasint,omitempty"`
	Recursive bool   `json:"recursive,omitempty" cbor:"5,keyasint,omitempty"`
	Force     bool   `json:"force,omitempty" cbor:"6,keyasint,omitempty"`
}

// Applied reports the outcome of an Apply. S2C.
type Applied struct {
	Mount     string    `json:"mount" cbor:"0,keyasint,omitempty"`
	Batch     uint64    `json:"batch,omitempty" cbor:"1,keyasint,omitempty"`
	Files     int64     `json:"files,omitempty" cbor:"2,keyasint,omitempty"`
	Bytes     int64     `json:"bytes,omitempty" cbor:"3,keyasint,omitempty"`
	Restarted bool      `json:"restarted,omitempty" cbor:"4,keyasint,omitempty"`
	Errors    []OpError `json:"errors,omitempty" cbor:"5,keyasint,omitempty"`
}

// OpError is a per-path failure inside Applied.
type OpError struct {
	Path string `json:"path" cbor:"0,keyasint,omitempty"`
	Code string `json:"code" cbor:"1,keyasint,omitempty"`
	Msg  string `json:"msg,omitempty" cbor:"2,keyasint,omitempty"`
}

// Renew extends the session. C2S.
type Renew struct {
	Session string `json:"session" cbor:"0,keyasint,omitempty"`
}

// Renewed answers Renew. S2C.
type Renewed struct {
	Expires time.Time `json:"expires" cbor:"0,keyasint,omitempty"`
}

// Run is the first frame of a RUN stream; the rest of the stream is the
// exec frame protocol. C2S.
type Run struct {
	Cmd     []string          `json:"cmd,omitempty" cbor:"0,keyasint,omitempty"`
	Env     map[string]string `json:"env,omitempty" cbor:"1,keyasint,omitempty"`
	Cwd     string            `json:"cwd,omitempty" cbor:"2,keyasint,omitempty"`
	TTY     bool              `json:"tty,omitempty" cbor:"3,keyasint,omitempty"`
	Cols    int               `json:"cols,omitempty" cbor:"4,keyasint,omitempty"`
	Rows    int               `json:"rows,omitempty" cbor:"5,keyasint,omitempty"`
	Restart bool              `json:"restart,omitempty" cbor:"6,keyasint,omitempty"`
}

// End closes the session. ApplyParked releases the held configuration
// instead of restoring the current one. C2S.
type End struct {
	Session     string `json:"session" cbor:"0,keyasint,omitempty"`
	ApplyParked bool   `json:"apply_parked,omitempty" cbor:"1,keyasint,omitempty"`
}

// Ended answers End. S2C.
type Ended struct {
	Reason string `json:"reason,omitempty" cbor:"0,keyasint,omitempty"`
}

// Error is the payload of FrameError on the control stream. S2C.
type Error struct {
	Code    string `json:"code" cbor:"0,keyasint,omitempty"`
	Message string `json:"message,omitempty" cbor:"1,keyasint,omitempty"`
}
