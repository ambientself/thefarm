BIN      := thefarm
EMU_PORT ?= 9297
ARCH     := $(shell uname -m | sed -e 's/arm64/aarch64/' -e 's/amd64/x86_64/')

.PHONY: build test integration run clean emulator emulator-env floci docker

build:
	go build -o bin/$(BIN) ./cmd/thefarm

test:
	go test ./...

# Integration tests exercise real clients against the proxy; they need an S3
# endpoint (make emulator / make floci) and network access.
integration:
	go test -tags integration ./test/integration/...

run: build
	./bin/$(BIN) serve --config thefarm.yaml

clean:
	rm -rf bin data

docker:
	docker build -t thefarm:dev .

# --- local S3 backends ---------------------------------------------------
# Official AWS Emulator: HTTPS on 127.0.0.1:$(EMU_PORT), per-run credentials
# and CA under ~/.aws/emulator/$(EMU_PORT)/. State is in memory (gone on stop)
# which is ideal for tests. Run `make emulator` in one terminal, then
# `eval "$$(make -s emulator-env)"` in the terminal that runs thefarm/tests.
emulator:
	docker build -t thefarm-aws-emulator --build-arg ARCH=$(ARCH) deploy/awsemulator
	mkdir -p $$HOME/.aws/emulator
	docker run --rm --memory=2g --memory-swap=2g \
		-p 127.0.0.1:$(EMU_PORT):$(EMU_PORT) \
		-e HOME=$$HOME \
		-v $$HOME/.aws/emulator:$$HOME/.aws/emulator \
		thefarm-aws-emulator -p $(EMU_PORT)

emulator-env:
	@echo 'export AWS_ENDPOINT_URL=https://127.0.0.1:$(EMU_PORT)'
	@echo 'export AWS_SHARED_CREDENTIALS_FILE=$$HOME/.aws/emulator/$(EMU_PORT)/emulator_credentials'
	@echo 'export AWS_CONFIG_FILE=$$HOME/.aws/emulator/$(EMU_PORT)/config'
	@echo 'export AWS_CA_BUNDLE=$$HOME/.aws/emulator/$(EMU_PORT)/ca.pem'
	@echo 'export AWS_EC2_METADATA_DISABLED=true'
	@echo 'export AWS_DISABLE_HOST_PREFIX_INJECTION=true'
	@echo 'export AWS_REGION=us-east-1'
	@echo 'unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE'

# Floci: plain HTTP on :4566, no credentials or TLS fuss, state persists for
# the container's lifetime. The easiest backend for interactive dev.
floci:
	docker run --rm -p 127.0.0.1:4566:4566 floci/floci:latest
