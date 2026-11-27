// Runs the tests on a Windows machine over SSH: the unit tests, and the tests that read and
// change the settings of the machine's own network. The machine is the one xtun's script
// describes: an SSH server that lets the key of xtun's `scripts/vm/common.ts` in as an
// administrator, a Rust toolchain and the Microsoft C++ build tools. This script brings
// `wintun.dll` along, for the interfaces the tests make, and the source tree with its
// dependencies.
//
//   node scripts/windows.ts <user@address>            everything
//   node scripts/windows.ts <user@address> <filter>   only the tests on the host's settings
//                                                     whose names contain <filter>

import process from "node:process";

import { guest, pushTools, sshMust, sshShown } from "../../xtun/scripts/vm/windows.ts";
import { checkRust, sourceArchive } from "./source.ts";

function main(): void {
  const [target, filter = ""] = process.argv.slice(2);
  const machine = guest(target, "node scripts/windows.ts <user@address> [filter]");
  checkRust(sshMust(machine.target, "rustc --version").trim());
  pushTools(machine);
  const profile = sshMust(machine.target, "echo %USERPROFILE%").trim();
  const source = `${profile}\\hostnet-test`;
  const targetDir = `${profile}\\hostnet-target`;
  // Without the parentheses, `if` would take everything after its condition as its own.
  sshMust(machine.target, `(if exist "${source}" rmdir /s /q "${source}") & mkdir "${source}" && tar -xf - -C "${source}"`, sourceArchive());
  const cargo = `cd /d "${source}\\hostnet" && set CARGO_TARGET_DIR=${targetDir}&& set XTUN_WINTUN=${machine.tools}\\wintun.dll&& cargo test --release --offline --locked --all-features`;
  const steps = [
    filter === "" ? cargo : "",
    `${cargo} --no-fail-fast --test host -- --ignored --test-threads=1 --nocapture ${filter}`,
  ].filter((step) => step !== "");
  let status = 0;
  for (const step of steps) {
    const ended = sshShown(machine.target, step);
    status = status === 0 ? ended : status;
  }
  process.exit(status);
}

main();
