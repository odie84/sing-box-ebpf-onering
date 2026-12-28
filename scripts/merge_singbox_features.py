package tls

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"syscall"
	"unsafe"
)

const (
	tcpRepair      = 19
	tcpRepairQueue = 20
	tcpQueueSeq    = 21
	tcpRepairOn    = 1
	tcpRepairOff   = 0
	tcpSendQueue   = 2
	tcpRecvQueue   = 1
)

func parseOneRingDesync(sni string) (realSNI, bugSNI string, ok bool) {
	if !strings.HasPrefix(sni, "onering:") {
		return "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(sni, "onering:"), ":")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func wrapOneRingDesyncConn(conn net.Conn, realSNI, bugSNI string) net.Conn {
	return &oneRingDesyncConn{
		Conn:    conn,
		realSNI: realSNI,
		bugSNI:  bugSNI,
	}
}

type oneRingDesyncConn struct {
	net.Conn
	realSNI string
	bugSNI  string
	done    bool
}

func unwrapSyscallConn(c net.Conn) syscall.Conn {
	type upstreamer interface {
		Upstream() any
	}
	type netUpstreamer interface {
		Upstream() net.Conn
	}
	for c != nil {
		if sc, ok := c.(syscall.Conn); ok {
			return sc
		}
		if u, ok := c.(netUpstreamer); ok {
			c = u.Upstream()
			continue
		}
		if u, ok := c.(upstreamer); ok {
			if next, ok2 := u.Upstream().(net.Conn); ok2 {
				c = next
				continue
			}
		}
		break
	}
	return nil
}

func getsockoptUint32(fd int, level, opt int) (uint32, error) {
	var val uint32
	vallen := uint32(unsafe.Sizeof(val))
	_, _, errno := syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		uintptr(fd),
		uintptr(level),
		uintptr(opt),
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Pointer(&vallen)),
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	return val, nil
}

func (c *oneRingDesyncConn) Write(p []byte) (int, error) {
	if c.done {
		return c.Conn.Write(p)
	}
	c.done = true

	if len(p) > 43 && p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x01 {
		fake := buildFakeClientHello(p, c.realSNI, c.bugSNI)
		laddr, ok1 := c.Conn.LocalAddr().(*net.TCPAddr)
		raddr, ok2 := c.Conn.RemoteAddr().(*net.TCPAddr)
		if len(fake) > 0 && ok1 && ok2 && laddr.IP.To4() != nil && raddr.IP.To4() != nil {
			if sc := unwrapSyscallConn(c.Conn); sc != nil {
				if raw, err := sc.SyscallConn(); err == nil {
					var seq, ack uint32
					var gotSeq bool
					_ = raw.Control(func(fd uintptr) {
						f := int(fd)
						if err := syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, tcpRepair, tcpRepairOn); err == nil {
							_ = syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, tcpRepairQueue, tcpSendQueue)
							s, errS := getsockoptUint32(f, syscall.IPPROTO_TCP, tcpQueueSeq)
							_ = syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, tcpRepairQueue, tcpRecvQueue)
							a, errA := getsockoptUint32(f, syscall.IPPROTO_TCP, tcpQueueSeq)
							_ = syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, tcpRepair, tcpRepairOff)
							if errS == nil && errA == nil {
								seq = s
								ack = a
								gotSeq = true
							}
						}
					})
					if gotSeq {
						sendRawFakeTCP(laddr.IP.To4(), raddr.IP.To4(), uint16(laddr.Port), uint16(raddr.Port), seq, ack, fake)
					}
				}
			}
		}
	}
	return c.Conn.Write(p)
}

func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func sendRawFakeTCP(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, payload []byte) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return
	}
	defer syscall.Close(fd)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, 666)

	tcpLen := 20 + len(payload)
	totalLen := 20 + tcpLen
	pkt := make([]byte, totalLen)

	// IPv4 Header (TTL = 3)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	pkt[6] = 0x40 // DF
	pkt[8] = 3    // TTL = 3 (gugur di operator sebelum VPS!)
	pkt[9] = syscall.IPPROTO_TCP
	copy(pkt[12:16], srcIP)
	copy(pkt[16:20], dstIP)
	binary.BigEndian.PutUint16(pkt[10:12], checksum(pkt[:20]))

	// TCP Header
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50 // Data offset 5 (20 bytes)
	tcp[13] = 0x18 // PSH + ACK
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)

	// TCP Pseudo-header checksum
	pseudo := make([]byte, 12+tcpLen)
	copy(pseudo[0:4], srcIP)
	copy(pseudo[4:8], dstIP)
	pseudo[9] = syscall.IPPROTO_TCP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(tcpLen))
	copy(pseudo[12:], tcp)
	binary.BigEndian.PutUint16(tcp[16:18], checksum(pseudo))

	var addr syscall.SockaddrInet4
	addr.Port = int(dstPort)
	copy(addr.Addr[:], dstIP)
	_ = syscall.Sendto(fd, pkt, 0, &addr)
}

func buildFakeClientHello(hello []byte, realSNI, bugSNI string) []byte {
	idx := bytes.Index(hello, []byte(realSNI))
	if idx < 5 {
		return nil
	}
	diff := len(bugSNI) - len(realSNI)
	out := make([]byte, 0, len(hello)+diff)
	out = append(out, hello[:idx]...)
	out = append(out, []byte(bugSNI)...)
	out = append(out, hello[idx+len(realSNI):]...)

	recLen := int(out[3])<<8 | int(out[4]) + diff
	if recLen <= 0 || recLen > 65535 {
		return nil
	}
	out[3] = byte(recLen >> 8)
	out[4] = byte(recLen)

	hsLen := int(out[6])<<16 | int(out[7])<<8 | int(out[8]) + diff
	if hsLen <= 0 {
		return nil
	}
	out[6] = byte(hsLen >> 16)
	out[7] = byte(hsLen >> 8)
	out[8] = byte(hsLen)

	pos := 38
	if pos >= len(out) {
		return nil
	}
	sessIDLen := int(out[pos])
	pos += 1 + sessIDLen
	if pos+2 > len(out) {
		return nil
	}
	cipherLen := int(out[pos])<<8 | int(out[pos+1])
	pos += 2 + cipherLen
	if pos+1 > len(out) {
		return nil
	}
	compLen := int(out[pos])
	pos += 1 + compLen
	if pos+2 > len(out) {
		return nil
	}
	extTotal := int(out[pos])<<8 | int(out[pos+1]) + diff
	out[pos] = byte(extTotal >> 8)
	out[pos+1] = byte(extTotal)
	pos += 2

	for pos+4 <= len(out) {
		extType := int(out[pos])<<8 | int(out[pos+1])
		extLen := int(out[pos+2])<<8 | int(out[pos+3])
		if extType == 0x0000 && pos+9 <= idx {
			newExtLen := extLen + diff
			out[pos+2] = byte(newExtLen >> 8)
			out[pos+3] = byte(newExtLen)
			listLen := int(out[pos+4])<<8 | int(out[pos+5]) + diff
			out[pos+4] = byte(listLen >> 8)
			out[pos+5] = byte(listLen)
			nameLen := int(out[pos+7])<<8 | int(out[pos+8]) + diff
			out[pos+7] = byte(nameLen >> 8)
			out[pos+8] = byte(nameLen)
			break
		}
		pos += 4 + extLen
	}
	return out
}
