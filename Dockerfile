FROM golang:1.25.11-bookworm AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN GOPROXY=off go build -mod=readonly -buildvcs=false -trimpath \
    -o /out/ ./cmd/mlkem-check ./cmd/mldsa-check
RUN /out/mlkem-check standalone --json && /out/mldsa-check standalone --json

FROM scratch
COPY --from=build /out/ /usr/local/bin/
WORKDIR /vectors
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/mlkem-check"]
CMD ["standalone", "--json"]
