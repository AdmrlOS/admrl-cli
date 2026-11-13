# Fuzzing

quic-go contains native Go fuzz targets. The AdmrlOS fork does not run OSS-Fuzz or ClusterFuzzLite; run the targets locally with `go test -fuzz`.

| Package | Fuzz target |
| ------- | ----------- |
| `.` | `FuzzFrameSorter`, `FuzzFindSNI` |
| `./internal/wire` | `FuzzFrames`, `FuzzHeaderParser`, `FuzzTransportParameters` |
| `./internal/handshake` | `FuzzHandshake` |
| `./http3` | `FuzzFrameParser`, `FuzzHeaderParsing`, `FuzzParsePriority` |
| `./qlogwriter/jsontext` | `FuzzEncoder` |

Run one target at a time, for example:

```sh
go test -run '^$' -fuzz '^FuzzFrames$' -fuzztime 5m ./internal/wire
```

The seed corpora come from `github.com/quic-go/go-ossfuzz-seeds` and the `testdata/fuzz` directories. New failing inputs are written to `testdata/fuzz/<target>/` in the package directory; add them to a regression test before fixing the bug.

Without `-fuzz`, `go test` runs each target once over its seed corpus, so the targets are also exercised by the normal unit tests.
