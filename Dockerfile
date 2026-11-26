FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /aegis .
FROM alpine:3.22
COPY --from=build /aegis /aegis
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/aegis"]
