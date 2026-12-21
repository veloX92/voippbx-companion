package sipwatcher

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"strconv"
	"strings"
)

const maxMessage = 65536

type message struct {
	start   string
	headers textproto.MIMEHeader
}

func parseMessage(reader *bufio.Reader) (message, error) {
	var m message
	readLine := func() (string, error) {
		data, err := reader.ReadSlice('\n')
		return strings.TrimRight(string(data), "\r\n"), err
	}
	start, err := readLine()
	if err != nil || start == "" {
		return m, err
	}
	m.start = start
	m.headers = make(textproto.MIMEHeader)
	budget := maxMessage - len(start)
	for {
		line, err := readLine()
		if err != nil {
			return message{}, err
		}
		budget -= len(line) + 2
		if budget < 0 {
			return message{}, errors.New("oversized SIP message")
		}
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return message{}, errors.New("invalid SIP header")
		}
		switch strings.ToLower(key) {
		case "v":
			key = "Via"
		case "f":
			key = "From"
		case "t":
			key = "To"
		case "i":
			key = "Call-ID"
		case "l":
			key = "Content-Length"
		}
		m.headers.Add(key, strings.TrimSpace(value))
	}
	if value := m.headers.Get("Content-Length"); value != "" {
		size, err := strconv.Atoi(value)
		if err != nil || size < 0 || size > budget {
			return message{}, errors.New("invalid SIP content length")
		}
		if _, err := io.CopyN(io.Discard, reader, int64(size)); err != nil {
			return message{}, err
		}
	}
	return m, nil
}

func (m message) method() string { method, _, _ := strings.Cut(m.start, " "); return method }
func (m message) status() int {
	fields := strings.Fields(m.start)
	if len(fields) < 2 || fields[0] != "SIP/2.0" {
		return 0
	}
	status, _ := strconv.Atoi(fields[1])
	return status
}

func response(m message, status int, reason, tag string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "SIP/2.0 %d %s\r\n", status, reason)
	for _, key := range []string{"Via", "From", "To", "Call-ID", "CSeq"} {
		for _, value := range m.headers.Values(key) {
			if key == "To" && status > 100 && !strings.Contains(strings.ToLower(value), ";tag=") {
				value += ";tag=" + tag
			}
			fmt.Fprintf(&b, "%s: %s\r\n", key, value)
		}
	}
	b.WriteString("Content-Length: 0\r\n\r\n")
	return b.Bytes()
}
