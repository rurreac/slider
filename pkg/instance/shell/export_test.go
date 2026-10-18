package shell

import "net"

// AddWinChannel registers ch to receive the window-change payloads Resize sends.
func (s *Service) AddWinChannel(conn net.Conn, ch chan []byte) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.winChannels[conn] = ch
}
