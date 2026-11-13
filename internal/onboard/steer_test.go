package onboard

import "testing"

func TestSteerFloor(t *testing.T) {
	if got, want := SteerFloor(HeadBytes(LargeBootBytes), GiB), HeadBytes(LargeBootBytes)+MainNeed(GiB)+SteerMargin; got != want {
		t.Fatalf("floor %d, want %d", got, want)
	}
}

func TestSteerRelease(t *testing.T) {
	// Ten 256 MiB chunks at 1, 2, ... 10 GiB, sorted by Low.
	var b []Ballast
	for i := int64(1); i <= 10; i++ {
		b = append(b, Ballast{Low: i * GiB, Size: BallastChunk})
	}
	for _, c := range []struct {
		name               string
		floor, avail, need int64
		n                  int
		above              int64
	}{
		{"all above the floor go even when avail already covers need", 6 * GiB, GiB, GiB, 5, 5 * BallastChunk},
		{"all above the floor go with no avail shortfall at all", 6 * GiB, 100 * GiB, 1, 5, 5 * BallastChunk},
		{"need within the room above keeps every chunk below the floor", 6 * GiB, 0, 3 * BallastChunk, 5, 5 * BallastChunk},
		{"need exactly the room above keeps the lower chunks", 6 * GiB, 0, 5 * BallastChunk, 5, 5 * BallastChunk},
		{"short by a byte releases one chunk below the floor", 6 * GiB, 0, 5*BallastChunk + 1, 6, 5 * BallastChunk},
		{"avail counts toward need before lower chunks go", 6 * GiB, BallastChunk, 6 * BallastChunk, 5, 5 * BallastChunk},
		{"below-floor chunks go highest first only while short", 6 * GiB, 0, 7 * BallastChunk, 7, 5 * BallastChunk},
		{"floor between chunk starts counts only chunks wholly above", 6*GiB + 1, 0, BallastChunk, 4, 4 * BallastChunk},
		{"floor between chunk starts, still short", 6*GiB + 1, 0, 5 * BallastChunk, 5, 4 * BallastChunk},
		{"more than all ballast", 0, 0, 100 * GiB, 10, 10 * BallastChunk},
		{"floor above everything, short", 20 * GiB, 0, BallastChunk, 1, 0},
		{"floor above everything, room already free", 20 * GiB, GiB, GiB, 0, 0},
	} {
		n, above := SteerRelease(b, c.floor, c.avail, c.need)
		if n != c.n || above != c.above {
			t.Errorf("%s: n %d above %d, want %d %d", c.name, n, above, c.n, c.above)
		}
	}
	if n, above := SteerRelease(nil, 0, 0, GiB); n != 0 || above != 0 {
		t.Fatalf("no ballast: %d %d", n, above)
	}
}
