// Measures how long it takes to find the process behind a connection, with hostnet and with the
// crates netstat2 and netsock, on this machine and on Linux in a container. `bench/` holds
// the one program that asks each library the same question, about one of a number of
// connections it holds open itself.
//
//   node scripts/bench.ts [rounds]
//
// Prints the median time of a lookup for each library and each number of connections, and
// fails if hostnet is behind another library where the host has up to a thousand connections.

import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { buildImage, environment, volumes } from "./linux.ts";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const libraries = ["hostnet", "netstat2", "netsock"];
const sizes = [100, 1000, 3000];

interface Measured {
  system: string;
  library: string;
  connections: number;
  /// The median time of a lookup, in microseconds.
  median: number;
}

function must(command: string, args: string[], cwd: string): string {
  const result = spawnSync(command, args, { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(" ")} failed:\n${result.stdout}\n${result.stderr}`);
  }
  return result.stdout;
}

/// The measurements among the lines the program printed.
function read(system: string, output: string): Measured[] {
  const measured: Measured[] = [];
  for (const line of output.split("\n")) {
    const found = /^(\S+) (\d+) connections: median ([\d.]+) us/.exec(line);
    if (found !== null) {
      measured.push({ system, library: found[1], connections: Number(found[2]), median: Number(found[3]) });
    }
  }
  return measured;
}

/// The command lines that run every library at every size, one after another.
function runs(program: string, rounds: number): string {
  return sizes.flatMap((size) => libraries.map((library) => `${program} ${library} ${size} ${rounds}`)).join(" && ");
}

function here(rounds: number): Measured[] {
  const bench = resolve(repo, "bench");
  const rustup = `${process.env.HOME}/.cargo/bin`;
  must(`${rustup}/cargo`, ["build", "--release", "--locked"], bench);
  return read(process.platform === "darwin" ? "macOS" : process.platform, must("sh", ["-c", runs("./target/release/owner", rounds)], bench));
}

function linux(rounds: number): Measured[] {
  const image = buildImage();
  const script = `cargo build --release --locked 2>&1 | tail -1 && ${runs("/target/bench/release/owner", rounds)}`;
  const output = must(
    "docker",
    ["run", "--rm", "--ulimit", "nofile=65536:65536", ...volumes, ...environment, "-e", "CARGO_TARGET_DIR=/target/bench", "-w", "/src/bench", image, "sh", "-c", script],
    repo,
  );
  return read("Linux", output);
}

function main(): void {
  const rounds = Number(process.argv[2] ?? "200");
  const measured = [...here(rounds), ...linux(rounds)];
  let behind = false;
  for (const system of [...new Set(measured.map((one) => one.system))]) {
    console.log(`\n${system}: the median time of a lookup, in milliseconds`);
    console.log(["connections", ...libraries].map((cell) => cell.padStart(12)).join(""));
    for (const size of sizes) {
      const row = libraries.map((library) => measured.find((one) => one.system === system && one.library === library && one.connections === size)?.median ?? Number.NaN);
      console.log([String(size), ...row.map((micros) => (micros / 1000).toFixed(3))].map((cell) => cell.padStart(12)).join(""));
      if (size <= 1000 && row.slice(1).some((other) => other < row[0])) {
        behind = true;
      }
    }
  }
  if (behind) {
    console.error("\nhostnet is behind another library");
    process.exit(1);
  }
}

main();
