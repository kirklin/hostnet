// Runs the tests on an Android emulator, as root: the unit tests, and the tests that read and
// change the settings of the emulator's own network. Then the tests of what an application may
// do, in the place of an application. The emulator is the one of xtun's script, which lies
// next to this repository, with what it needs: the Android SDK with its emulator, a system
// image with Google APIs for this machine's processor, the NDK, and the Rust target for
// Android.
//
//   node scripts/android.ts            everything
//   node scripts/android.ts <filter>   only the tests that change the host's settings and
//                                      whose names contain <filter>; with a filter that
//                                      begins with `application_`, those of an application

import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { adb, boot, linker, serial, shell, target, waitUntilGone } from "../../xtun/scripts/android.ts";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const guest = "/data/local/tmp/hostnet";
/// What the names of the tests begin with that run in the place of an application, and the
/// user they run as: one of the numbers Android gives to applications, which none has here.
const application = "application_";
const user = 10250;

/// Builds the test programs and returns where they are.
function build(): string[] {
  const rustup = `${process.env.HOME}/.cargo/bin`;
  const variable = `CARGO_TARGET_${target.toUpperCase().replaceAll("-", "_")}_LINKER`;
  // The compiler of rustup comes first: only it has the target.
  const env = { ...process.env, PATH: `${rustup}:${process.env.PATH}`, [variable]: linker() };
  const listing = spawnSync(`${rustup}/cargo`, ["test", "--release", "--locked", "--all-features", "--target", target, "--lib", "--test", "host", "--no-run", "--message-format=json"], {
    cwd: repo,
    env,
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
  if (listing.status !== 0) {
    throw new Error(`building the tests failed:\n${listing.stderr}`);
  }
  const programs: string[] = [];
  for (const line of listing.stdout.trim().split("\n")) {
    const message = JSON.parse(line);
    if (message.reason === "compiler-artifact" && message.executable) {
      programs.push(message.executable as string);
    }
  }
  return programs;
}

function main(): void {
  const filter = process.argv[2] ?? "";
  const programs = build();
  const started = boot();
  let status = 1;
  try {
    console.log(`Android ${shell("getprop ro.build.version.release").out}, ${shell("uname -rm").out}`);
    // The emulator joins its Wi-Fi network some time after it has started, and its default
    // network changes when it has. The tests run on a network that stays: the Wi-Fi is off
    // while they run, and they begin once no rule of the system names it and the rule of the
    // default network is there, at 31000 since Android 12 and at 22000 before.
    shell("svc wifi disable");
    const settled = () => {
      const rules = shell("ip rule").out;
      return !rules.includes("wlan") && /^\d+:\s+from all fwmark 0x0\/0xffff iif lo lookup \S+\s*$/m.test(rules);
    };
    for (let i = 0; i < 120 && !settled(); i += 1) {
      spawnSync("sleep", ["0.5"]);
    }
    if (!settled()) {
      throw new Error(`the network of the emulator did not settle:\n${shell("ip rule").out}`);
    }
    shell(`rm -rf ${guest} && mkdir -p ${guest}`);
    for (const program of programs) {
      const pushed = spawnSync(adb, ["-s", serial, "push", program, `${guest}/`], { encoding: "utf8" });
      if (pushed.status !== 0) {
        throw new Error(`pushing ${program} failed:\n${pushed.stderr}`);
      }
    }
    const rules = ["ip rule", "ip -6 rule"];
    // An application reaches its interface through the network the system made for it; the
    // tests reach theirs through the main routing table, which a rule puts first while they
    // run. Android keeps the IPv6 routes of each interface in a table of the interface's own;
    // with 0 a new interface has them in the main table, as its IPv4 routes are.
    const table = "/proc/sys/net/ipv6/conf/default/accept_ra_rt_table";
    const lines = [
      `cd ${guest}`,
      "export TMPDIR=/data/local/tmp",
      ...rules.map((rule) => `${rule} add pref 1 lookup main`),
      `table=$(cat ${table})`,
      `echo 0 > ${table}`,
      "status=0",
    ];
    for (const program of programs) {
      const name = program.split("/").pop() as string;
      if (filter === "") {
        lines.push(`./${name} || status=1`);
      }
      lines.push(`./${name} --ignored --skip application_ --test-threads=1 --nocapture ${filter} || status=1`);
    }
    lines.push(`echo $table > ${table}`, ...rules.map((rule) => `${rule} del pref 1`));
    // The tests of what an application may do run on the system as it is, in the place of an
    // application: the program is started by root and, told so by the variable, becomes the
    // user below under the rules of an application before its tests begin.
    if (filter === "" || filter.startsWith(application)) {
      for (const program of programs) {
        const name = program.split("/").pop() as string;
        if (name.startsWith("host-")) {
          lines.push(`HOSTNET_APPLICATION=${user} ./${name} --ignored --test-threads=1 --nocapture ${filter === "" ? application : filter} || status=1`);
        }
      }
    }
    lines.push("exit $status");
    status = spawnSync(adb, ["-s", serial, "shell", lines.join("\n")], { stdio: "inherit" }).status ?? 1;
    shell("svc wifi enable");
  } finally {
    if (started) {
      spawnSync(adb, ["-s", serial, "emu", "kill"]);
      waitUntilGone();
    }
  }
  process.exit(status);
}

main();
