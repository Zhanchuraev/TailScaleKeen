package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"
)

type siteSpec struct {
	Mode, Realm, Tun, Bind, Client, MAC, Peer, PeerIP string
	Mask                                              int
}

type siteSession struct {
	siteSpec
	ctx                            context.Context
	cancel                         context.CancelFunc
	book                           siteBook
	listeners                      []io.Closer
	slots                          chan struct{}
	dnsSlots                       chan struct{}
	queries, connections, failures atomic.Uint64
}

func (s *siteSession) stop() {
	s.cancel()
	for _, l := range s.listeners {
		l.Close()
	}
}
func siteRead(c net.Conn, n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(c, b)
	return b, err
}

func siteSocks(ctx context.Context, host string, port uint16, mask int) (net.Conn, error) {
	if !siteAllowed(host, mask) || port != 443 && port != 80 {
		return nil, errors.New("invalid destination")
	}
	var dial net.Dialer
	c, err := dial.DialContext(ctx, "tcp4", "127.0.0.1:1080")
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	hello, err := siteRead(c, 2)
	if err != nil || hello[0] != 5 || hello[1] != 0 {
		return nil, errors.New("SOCKS negotiation failed")
	}
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	if _, err = c.Write(binary.BigEndian.AppendUint16(req, port)); err != nil {
		return nil, err
	}
	h, err := siteRead(c, 4)
	if err != nil || h[0] != 5 || h[1] != 0 || h[2] != 0 {
		return nil, errors.New("SOCKS rejected")
	}
	n := 4
	switch h[3] {
	case 1:
	case 4:
		n = 16
	case 3:
		length, e := siteRead(c, 1)
		if e != nil {
			return nil, e
		}
		n = int(length[0])
	default:
		return nil, errors.New("SOCKS address")
	}
	if _, err = siteRead(c, n+2); err != nil {
		return nil, err
	}
	ok = true
	return c, nil
}

func siteRemote(ctx context.Context, ip string, port int) (net.Conn, error) {
	dial := net.Dialer{Timeout: 3 * time.Second}
	return dial.DialContext(ctx, "tcp4", net.JoinHostPort(ip, strconv.Itoa(port)))
}

func siteVerify(ctx context.Context, ip string, mask int) error {
	c, e := siteRemote(ctx, ip, 18531)
	if e == nil {
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if reply, e := siteRead(c, 5); e == nil && string(reply[:4]) == "TSK1" && int(reply[4])&mask == mask {
			return nil
		}
	}
	return E("Источник не подтвердил доступ к выбранным сервисам.", 409)
}

func (s *siteSession) dial(host string, port uint16) (net.Conn, error) {
	if s.Mode == "share" {
		return siteSocks(s.ctx, host, port, s.Mask)
	}
	c, e := siteRemote(s.ctx, s.PeerIP, 18532)
	if e != nil {
		return nil, e
	}
	c.SetDeadline(time.Now().Add(12 * time.Second))
	header := binary.BigEndian.AppendUint16([]byte{'T', 'S', 'K', '1', byte(len(host))}, port)
	if _, e = c.Write(append(header, host...)); e == nil {
		if reply, e := siteRead(c, 1); e == nil && reply[0] == 1 {
			return c, nil
		}
	}
	c.Close()
	return nil, errors.New("unavailable")
}

func (s *siteSession) proxy(c *net.TCPConn, remote bool) {
	var host string
	var port uint16
	if remote {
		h, e := siteRead(c, 7)
		if e != nil || string(h[:4]) != "TSK1" {
			return
		}
		name, e := siteRead(c, int(h[4]))
		if e != nil {
			return
		}
		host, port = string(name), binary.BigEndian.Uint16(h[5:])
	} else {
		dst := siteOriginal(c)
		if !dst.IsValid() {
			return
		}
		host, port = s.book.lookup(dst.Addr(), time.Now()), dst.Port()
	}
	if (port != 80 && port != 443) || !siteAllowed(host, s.Mask) {
		s.failures.Add(1)
		return
	}
	upstream, err := s.dial(host, port)
	if err != nil {
		s.failures.Add(1)
		return
	}
	defer upstream.Close()
	if remote {
		if _, err = c.Write([]byte{1}); err != nil {
			return
		}
	}
	s.connections.Add(1)
	limit := time.Now().Add(2 * time.Hour)
	c.SetDeadline(limit)
	upstream.SetDeadline(limit)
	undo := context.AfterFunc(s.ctx, func() { c.Close(); upstream.Close() })
	defer undo()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, c)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
		upstream.SetReadDeadline(time.Now().Add(45 * time.Second))
	}()
	_, _ = io.Copy(c, upstream)
	c.CloseWrite()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	<-done
}

func siteFrame(msg []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
}
func siteReadFrame(c net.Conn) ([]byte, error) {
	l, e := siteRead(c, 2)
	if e != nil {
		return nil, e
	}
	n := int(binary.BigEndian.Uint16(l))
	if n < 12 || n > 4096 {
		return nil, errors.New("DNS length")
	}
	return siteRead(c, n)
}

func (s *siteSession) resolve(msg []byte, tcp bool) []byte {
	host, _, ok := siteQuestion(msg)
	if !ok {
		return nil
	}
	if siteAllowed(host, s.Mask) {
		s.queries.Add(1)
		return s.book.answer(msg, s.Mask, time.Now())
	}
	if s.Mode == "share" {
		return s.book.answer(msg, s.Mask, time.Now())
	}
	// Receiver only redirects requests originally addressed to its own resolver.
	// Other names are resolved there, never passed to the remote peer.
	proto := "udp4"
	if tcp {
		proto = "tcp4"
	}
	c, e := net.DialTimeout(proto, s.Bind+":53", time.Second)
	if e != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if tcp {
		if _, e = c.Write(siteFrame(msg)); e != nil {
			return nil
		}
		b, _ := siteReadFrame(c)
		return b
	}
	if _, e = c.Write(msg); e != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, e := c.Read(buf)
	if e != nil {
		return nil
	}
	return buf[:n]
}

func (s *siteSession) tcp(l net.Listener, port int) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		c := conn.(*net.TCPConn)
		if c.RemoteAddr().(*net.TCPAddr).IP.String() != s.Client || s.ctx.Err() != nil {
			c.Close()
			continue
		}
		slots := s.slots
		if port == 18553 || port == 18531 {
			slots = s.dnsSlots
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-slots; c.Close() }()
			c.SetDeadline(time.Now().Add(8 * time.Second))
			switch port {
			case 18531:
				c.Write([]byte{'T', 'S', 'K', '1', byte(s.Mask)})
			case 18553:
				for range 16 {
					msg, e := siteReadFrame(c)
					if e != nil || s.ctx.Err() != nil {
						return
					}
					reply := s.resolve(msg, true)
					if reply == nil {
						return
					}
					if _, e = c.Write(siteFrame(reply)); e != nil {
						return
					}
				}
			default:
				s.proxy(c, port == 18532)
			}
		}()
	}
}
func (s *siteSession) udp(l *net.UDPConn) {
	var buf [4097]byte
	for {
		n, addr, e := l.ReadFromUDPAddrPort(buf[:])
		if e != nil {
			return
		}
		if addr.Addr().String() != s.Client || n > 4096 || s.ctx.Err() != nil {
			continue
		}
		select {
		case s.dnsSlots <- struct{}{}:
		default:
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-s.dnsSlots }()
			if r := s.resolve(msg, false); r != nil {
				l.WriteToUDPAddrPort(r, addr)
			}
		}()
	}
}

func siteStart(spec siteSpec) (*siteSession, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &siteSession{siteSpec: spec, ctx: ctx, cancel: cancel, slots: make(chan struct{}, 96), dnsSlots: make(chan struct{}, 40)}
	lc := siteBind(spec.Tun)
	ports := []int{18553, 18580}
	if spec.Mode == "share" {
		ports = append(ports, 18532, 18531)
	}
	for _, port := range ports {
		l, e := lc.Listen(ctx, "tcp4", spec.Bind+":"+strconv.Itoa(port))
		if e != nil {
			s.stop()
			return nil, E("Не удалось открыть служебный порт TCP на выбранном интерфейсе.", 409)
		}
		s.listeners = append(s.listeners, l)
		go s.tcp(l, port)
	}
	udp, e := lc.ListenPacket(ctx, "udp4", netip.AddrPortFrom(netip.MustParseAddr(spec.Bind), 18553).String())
	if e != nil {
		s.stop()
		return nil, E("Не удалось открыть служебный порт DNS.", 409)
	}
	s.listeners = append(s.listeners, udp)
	go s.udp(udp.(*net.UDPConn))
	return s, nil
}
