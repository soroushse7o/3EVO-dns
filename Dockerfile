# syntax=docker/dockerfile:1
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/devdns .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata su-exec wget \
 && adduser -D -u 10001 -H -s /sbin/nologin devdns
COPY --from=build /out/devdns /usr/local/bin/devdns
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh && mkdir -p /data && chown devdns:devdns /data
EXPOSE 8080/tcp 853/tcp 853/udp
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["-listen", "0.0.0.0:8080", "-data", "/data/data.json"]