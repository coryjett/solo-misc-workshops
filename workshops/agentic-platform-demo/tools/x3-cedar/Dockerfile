# X3 Cedar decision service image: a small Go ext_authz gRPC server (cedar-go). Built and imported into
# the kind node by scripts/02-tools.sh; the policy is mounted from ConfigMap x3-cedar-policy.
FROM golang:1.23 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /x3-cedar .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /x3-cedar /x3-cedar
ENV CEDAR_POLICY=/policy/policy.cedar LISTEN_ADDR=:9090
EXPOSE 9090
USER nonroot:nonroot
ENTRYPOINT ["/x3-cedar"]
