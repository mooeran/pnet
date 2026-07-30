// Package vpn implements a Linux TUN-based overlay routed over libp2p streams.
package vpn

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
)

const ProtocolID = "/pnet/vpn/1.0.0"

const maxFrameSize = 65535

func writeJSONLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func readJSONLine(br *bufio.Reader, v any) error {
	line, err := br.ReadBytes('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(bytes.TrimSpace(line), v)
}

// ConnectRequest is sent by the client after opening a VPN stream.
type ConnectRequest struct {
	ClientAddr string `json:"client_addr"` // e.g. 10.88.0.2/32
}

// ConnectResponse is returned by the gateway.
type ConnectResponse struct {
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	ServerAddr string `json:"server_addr,omitempty"`
	MTU        int    `json:"mtu,omitempty"`
}
