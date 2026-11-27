// Runs the tests on FreeBSD, OpenBSD, NetBSD and illumos inside virtual machines: the unit
// tests, and the tests that read and change the settings of the machine's own network. The
// machines are those of xtun's scripts, which lie next to this repository: each is made once,
// with root let in by a key and a Rust toolchain from the system's packages, and every run
// starts from it and is thrown away.
//
//   node scripts/vm.ts <system>            everything
//   node scripts/vm.ts <system> <filter>   only the tests on the host's settings whose names
//                                          contain <filter>
//
// <system> is freebsd, openbsd, netbsd or illumos.

import { rmSync } from "node:fs";
import { resolve } from "node:path";
import process from "node:process";

import { boot, overlay, sshMust, sshShown, stop, type System, waitForSsh } from "../../xtun/scripts/vm/common.ts";
import { checkRust, sourceArchive } from "./source.ts";

/// Where the guest keeps the source tree with its dependencies, and what it builds from them.
const source = "/root/hostnet-test";
const target = "/root/hostnet-target";

const systems: Record<string, () => Promise<System>> = {
  freebsd: async () => (await import("../../xtun/scripts/vm/freebsd.ts")).system,
  openbsd: async () => (await import("../../xtun/scripts/vm/openbsd.ts")).system,
  netbsd: async () => (await import("../../xtun/scripts/vm/netbsd.ts")).system,
  illumos: async () => (await import("../../xtun/scripts/vm/illumos.ts")).system,
};

async function main(): Promise<void> {
  const [name, filter = ""] = process.argv.slice(2);
  const choose = name === undefined ? undefined : systems[name];
  if (choose === undefined) {
    throw new Error(`usage: node scripts/vm.ts <${Object.keys(systems).join("|")}> [filter]`);
  }
  const system = await choose();
  const prepared = await system.prepare();
  const disk = resolve(system.directory, "hostnet-run.qcow2");
  overlay(prepared, disk);
  const log = resolve(system.directory, "hostnet-run.log");
  const guest = boot(system.machine(disk, log));
  let status = 1;
  try {
    waitForSsh(system.port, system.bootSeconds, log);
    checkRust(sshMust(system.port, `${system.shell}rustc --version`));
    sshMust(system.port, `rm -rf ${source} && mkdir -p ${source} && tar -xf - -C ${source}`, sourceArchive());
    const cargo = `${system.shell}cd ${source}/hostnet && env CARGO_TARGET_DIR=${target} cargo test --release --offline --locked --all-features`;
    sshShown(system.port, `${system.shell}uname -srm && rustc --version`);
    const steps = [
      filter === "" ? cargo : "",
      `${cargo} --no-fail-fast --test host -- --ignored --test-threads=1 --nocapture ${filter === "" ? "" : `'${filter}'`}`,
    ].filter((step) => step !== "");
    status = 0;
    for (const step of steps) {
      const ended = sshShown(system.port, step);
      status = status === 0 ? ended : status;
    }
  } finally {
    stop(guest);
    rmSync(disk, { force: true });
  }
  process.exit(status);
}

await main();
