FROM golang:1.27-alpine AS build
WORKDIR /src
COPY src/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /push-relay ./cmd/push-relay

FROM alpine:3.23
RUN apk add --no-cache ca-certificates jq
COPY --from=build /push-relay /push-relay
COPY run.sh /run.sh
ENTRYPOINT ["/bin/sh", "/run.sh"]
