.PHONY: all build fmt clippy test run clean

all: build

build:
	cargo build --release

fmt:
	cargo fmt

clippy:
	cargo clippy --all-targets -- -D warnings

test:
	cargo test

run:
	cargo run --bin server

clean:
	cargo clean
