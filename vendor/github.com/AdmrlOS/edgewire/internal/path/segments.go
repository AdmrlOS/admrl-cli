package path

import "net"

func writeSegments(b []byte, size int, write func([]byte, net.Addr) (int, error)) (int, error) {
	if size <= 0 {
		return write(b, virtualRemote)
	}
	total := 0
	for len(b) > 0 {
		segment := b[:min(size, len(b))]
		n, err := write(segment, virtualRemote)
		total += n
		if err != nil {
			return total, err
		}
		b = b[len(segment):]
	}
	return total, nil
}
