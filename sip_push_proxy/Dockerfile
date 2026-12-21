FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /sip-push-proxy ./cmd/sip-push-proxy

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /sip-push-proxy /sip-push-proxy
EXPOSE 8082
ENTRYPOINT ["/sip-push-proxy"]
