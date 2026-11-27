#!/bin/sh
# Runs, on this Mac, the test that has the packet filter hand a connection to a listener and
# asks the filter where the connection was going. `scripts/apple.ts` leaves this test out: it
# turns the packet filter of the machine on for as long as it runs, loads two rules into the
# anchor `com.apple/hostnet-test`, which the system's own rules call, and empties the anchor and
# gives the filter back when it ends. Builds as the current user and asks for the
# administrator password for the run.
#
#   sh scripts/apple-pf.sh

set -eu

cd "$(dirname "$0")/.."
PATH="$HOME/.cargo/bin:$PATH"
program="$(RUSTFLAGS="--cfg hostnet_pf" cargo test --release --locked --all-features --test host --no-run --target-dir target/pf --message-format=json \
    | jq -r 'select(.reason == "compiler-artifact" and .executable != null and .target.name == "host") | .executable')"
exec sudo "$program" --ignored --test-threads=1 --nocapture redirected
