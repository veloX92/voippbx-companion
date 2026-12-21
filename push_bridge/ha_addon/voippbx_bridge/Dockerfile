FROM golang:1.27-alpine AS build
WORKDIR /src
COPY src/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /push-bridge ./cmd/push-bridge

FROM alpine:3.23
RUN apk add --no-cache ca-certificates jq
COPY --from=build /push-bridge /push-bridge
COPY run.sh /run.sh
ENTRYPOINT ["/bin/sh", "/run.sh"]
