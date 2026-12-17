# amxd: the AMX core as a service. See README.md and service/openapi.yaml.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /amxd ./cmd/amxd

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /amxd /amxd
# 8443: public side (AMX server API), 8080: internal side (provider only).
EXPOSE 8443 8080
ENTRYPOINT ["/amxd"]
