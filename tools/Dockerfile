# Kod üretim araçları (protoc, protoc-gen-go, protoc-gen-go-grpc, sqlc).
# Üretilen kod depoya commit edilir; bu imaj yalnızca `make generate` içindir.
# Proje derlemesiyle aynı Go imajını temel alır (Makefile GO_IMAGE).
ARG GO_IMAGE=golang:1.27.4
FROM ${GO_IMAGE}
ARG PROTOC_VERSION=32.1
RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL -o /tmp/protoc.zip https://github.com/protocolbuffers/protobuf/releases/download/v${PROTOC_VERSION}/protoc-${PROTOC_VERSION}-linux-x86_64.zip \
 && unzip -q /tmp/protoc.zip -d /usr/local && rm /tmp/protoc.zip && chmod -R a+rX /usr/local/include
ENV GOBIN=/usr/local/bin
RUN go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12 \
 && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2 \
 && go install github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 \
 && rm -rf /root/.cache /go/pkg/mod
