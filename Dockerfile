FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/thefarm ./cmd/thefarm

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/thefarm /thefarm
EXPOSE 5000
ENTRYPOINT ["/thefarm", "serve"]
