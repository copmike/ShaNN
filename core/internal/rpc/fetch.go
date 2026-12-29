package rpc

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"ShaNNCore/gen"
	"ShaNNCore/internal/fetch"
	"ShaNNCore/internal/ipc"
	"ShaNNCore/internal/parentcheck"
)

func (s *server) HttpFetch(_ context.Context, in *gen.HttpFetchRequest) (*gen.HttpFetchResponse, error) {
	stream, err := ipc.OpenStream(in.GetBody().GetSocket(), in.GetBody().GetToken(), parentcheck.ParentPID)
	if err != nil {
		return nil, fmt.Errorf("open the data stream: %w", err)
	}
	header := make(http.Header)
	for _, h := range in.GetHeaders() {
		header.Set(h.GetName(), string(h.GetValue()))
	}

	// Not the request's context: the body outlives this call.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-stream.PeerGone()
		cancel()
	}()
	response, err := fetch.Open(ctx, fetch.Options{
		URL:         in.GetUrl(),
		Proxy:       in.GetProxy(),
		Header:      header,
		Insecure:    in.GetInsecure(),
		HTTP1Only:   in.GetHttp1Only(),
		TLSVersion:  in.GetTlsVersion(),
		IdleTimeout: time.Duration(in.GetIdleTimeoutMs()) * time.Millisecond,
	})
	if err != nil {
		stream.Close()
		return &gen.HttpFetchResponse{Error: To(err.Error())}, nil
	}

	go func() {
		_, err := io.CopyBuffer(stream, struct{ io.Reader }{response.Body}, make([]byte, 64<<10))
		response.Body.Close()
		stream.Finish(err)
	}()

	result := &gen.HttpFetchResponse{Status: To(int32(response.StatusCode)), ContentLength: To(response.ContentLength)}
	for name, values := range response.Header {
		result.Headers = append(result.Headers, &gen.HttpHeader{Name: To(name), Value: []byte(strings.Join(values, ", "))})
	}
	return result, nil
}
