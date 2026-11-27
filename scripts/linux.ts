// Runs the tests on Linux inside a privileged container: the unit tests, and the tests that
// read and change the settings of the container's own network.
//
//   node scripts/linux.ts            everything
//   node scripts/linux.ts <filter>   only the tests on the host's settings whose names contain <filter>

import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "..");
const image = "hostnet-test";

export const volumes = [
  "-v", `${repo}:/src:ro`,
  "-v", "hostnet-target:/target",
  "-v", "hostnet-cargo:/usr/local/cargo/registry",
];

export const privileged = [
  "--privileged",
  "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
  "--sysctl", "net.ipv6.conf.default.disable_ipv6=0",
  "--sysctl", "net.ipv4.conf.all.rp_filter=0",
  "--sysctl", "net.ipv4.conf.default.rp_filter=0",
];

export const environment = [
  "-e", "CARGO_TARGET_DIR=/target",
];

export function buildImage(): string {
  const result = spawnSync("docker", ["build", "-q", "-t", image, resolve(here, "linux")], { encoding: "utf8" });
  if (result.status !== 0) {
    throw new Error(`building the image failed:\n${result.stderr}`);
  }
  return image;
}

function main(): void {
  const filter = process.argv[2] ?? "";
  buildImage();
  const summary = "grep -E '^test result|FAILED|panicked|^error'";
  const script = [
    // A test that fails fails the run, whatever the filters after it let through.
    "set -eo pipefail",
    "uname -r",
    // systemd-resolved keeps the resolvers of each interface, and is asked over the message
    // bus of the system. Neither needs the rest of systemd: the directory systemd-resolved
    // keeps its files in is its own user's, and it is there once it answers.
    "mkdir -p /run/dbus /run/systemd/resolve",
    "chown systemd-resolve:systemd-resolve /run/systemd/resolve",
    "dbus-daemon --system --fork",
    "/lib/systemd/systemd-resolved 2>/dev/null &",
    "until resolvectl status >/dev/null 2>&1; do sleep 0.1; done",
    filter === "" ? `cargo test --release --locked --all-features 2>&1 | ${summary}` : "true",
    `cargo test --release --locked --no-fail-fast --all-features --lib --test host -- --ignored --test-threads=1 --nocapture ${filter} 2>&1 | grep -vE '^\\s*$'`,
  ].join("\n");
  const result = spawnSync(
    "docker",
    ["run", "--rm", ...privileged, ...volumes, ...environment, "-w", "/src", image, "bash", "-c", script],
    { stdio: "inherit" },
  );
  process.exit(result.status ?? 1);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
