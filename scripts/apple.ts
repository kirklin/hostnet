// Runs the tests on this Mac and in the iOS Simulator: the unit tests, and the tests that read
// and change the settings of the machine's own network. Builds as the current user, runs what
// changes nothing as the user, and asks for the administrator password once for the rest,
// which runs as root. The iOS part needs Xcode with an iOS runtime and the source of Rust's
// standard library (`rustup component add rust-src`); it uses xtun's script, which lies next
// to this repository.
//
//   node scripts/apple.ts            everything
//   node scripts/apple.ts <filter>   only the tests on the host's settings whose names contain
//                                    <filter>
//
// The tests that change settings make interfaces of their own and send to them only what goes
// to addresses kept for tests: the machine goes on as it was while they run.
//
// A program in a simulator runs as the user, who may not make a utun interface: the tests that
// are built for iOS and need one run as root as programs of the simulator's runtime outside a
// simulated iPhone, which find their system libraries under the runtime's files.

import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { inSimulator, runtime, target as simulator } from "../../xtun/scripts/ios.ts";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const rustup = `${process.env.HOME}/.cargo/bin`;

interface Built {
  /// The unit tests of the library.
  units: string[];
  /// The tests on the host's settings.
  host: string[];
}

/// Builds the test programs for this Mac, or for the simulator when `target` is given.
function build(target?: string): Built {
  // The compiler of rustup comes first. For the simulator it builds the standard library from
  // its source, which a stable compiler does only when told that it may.
  const env = { ...process.env, PATH: `${rustup}:${process.env.PATH}`, ...(target === undefined ? {} : { RUSTC_BOOTSTRAP: "1" }) };
  const forTarget = target === undefined ? [] : ["-Zbuild-std", "--target", target];
  const built: Built = { units: [], host: [] };
  const listing = spawnSync(`${rustup}/cargo`, ["test", "--release", "--locked", "--all-features", ...forTarget, "--lib", "--test", "host", "--no-run", "--message-format=json"], {
    cwd: repo,
    env,
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
  if (listing.status !== 0) {
    throw new Error(`building the tests${target === undefined ? "" : ` for ${target}`} failed:\n${listing.stderr}`);
  }
  for (const line of listing.stdout.trim().split("\n")) {
    const message = JSON.parse(line);
    if (message.reason === "compiler-artifact" && message.executable) {
      (message.target?.name === "host" ? built.host : built.units).push(message.executable as string);
    }
  }
  return built;
}

/// Runs a program as it is, and says whether it passed.
function passes(program: string, args: string[], env: NodeJS.ProcessEnv = process.env): boolean {
  console.log(`\n${program.split("/").pop()}`);
  return spawnSync(program, args, { stdio: "inherit", cwd: repo, env }).status === 0;
}

function main(): void {
  const [mode, ...rest] = process.argv.slice(2);
  if (mode === "--privileged") {
    // The part that runs as root: the macOS programs, then those of the simulator.
    const [filter, root, macCount, ...programs] = rest;
    const args = ["--ignored", "--test-threads=1", "--nocapture", ...(filter === "" ? [] : [filter])];
    let passed = true;
    programs.forEach((program, index) => {
      const env = index < Number(macCount) ? process.env : { ...process.env, DYLD_ROOT_PATH: root };
      passed = passes(program, args, env) && passed;
    });
    process.exit(passed ? 0 : 1);
  }
  const filter = mode ?? "";
  const mac = build();
  const ios = build(simulator);
  const chosen = runtime();
  let passed = true;
  if (filter === "") {
    for (const program of [...mac.units, ...mac.host]) {
      passed = passes(program, []) && passed;
    }
    passed = inSimulator(chosen, [...ios.units, ...ios.host]) && passed;
  }
  console.log("built; the tests that change settings run as root and ask for the password");
  const privileged = spawnSync(
    "sudo",
    [process.execPath, fileURLToPath(import.meta.url), "--privileged", filter, chosen.runtimeRoot, String(mac.host.length), ...mac.host, ...ios.host],
    { stdio: "inherit" },
  );
  process.exit(privileged.status === 0 && passed ? 0 : 1);
}

main();
