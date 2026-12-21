FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s\ -w -o /push-bridge ./cmd/push-bridge
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /push-bridge /push-bridge
USER nonroot:nonroot
EXPOSE 8081
ENTRYPOINT ["/push-bridge"]
