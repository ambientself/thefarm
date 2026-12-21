FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/thefarm ./cmd/thefarm

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/thefarm /thefarm
EXPOSE 5050
ENTRYPOINT ["/thefarm", "serve"]
# The binary's built-in default is :5000; the image, chart, and docs use 5050.
# Arguments to `docker run` (or a pod's args) replace this, and then the
# config file's listen applies.
CMD ["--listen", ":5050"]
