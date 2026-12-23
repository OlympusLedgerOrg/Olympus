#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Runs qualify-host.sh against a fake file tree (KGUARD_SYSROOT) with stub
// commands first on PATH. The stubs answer the way the real tools do on a good
// host; each test breaks one property and names the line that must report it.
// This proves the checks' logic. Only a run on the real host proves the host.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const QUALIFY = fileURLToPath(new URL("./qualify-host.sh", import.meta.url));
const FIXTURES = fileURLToPath(new URL("./setup-fixtures.sh", import.meta.url));
const RELEASE = "6.14.0-37-generic";
const LSM = "lockdown,capability,landlock,yama,apparmor,ima,evm";
const skip = process.platform === "linux" ? false : "the host scripts are Linux only";

const STUBS = {
  "systemd-detect-virt": `echo "\${FAKE_VIRT:-none}"; [ -n "\${FAKE_VIRT:-}" ]`,
  uname: `echo "\${FAKE_RELEASE:-${RELEASE}}"`,
  stat: `echo "\${FAKE_CGROUP_FS:-cgroup2fs}"`,
  mokutil: `printf '%b\\n' "\${FAKE_SB:-SecureBoot enabled}"`,
  tpm2_getcap: `echo "tpm2_getcap $*" >> "$STUB_LOG"
[ -z "\${FAKE_TPM_ERROR:-}" ] || { echo "ERROR: Could not load tcti" >&2; exit 1; }
case "$3" in
  properties-fixed)
    echo "TPM2_PT_FAMILY_INDICATOR:"; echo "  raw: 0x322E3000"; echo '  value: "2.0"'
    echo "TPM2_PT_MANUFACTURER:"; echo "  raw: \${FAKE_TPM_RAW:-0x4E544300}"; echo '  value: "NTC"'
    echo "TPM2_PT_VENDOR_STRING_1:"; echo "  raw: 0x4E504354"; echo '  value: "NPCT"'
    echo "TPM2_PT_VENDOR_STRING_2:"; echo "  raw: 0x37357800"; echo '  value: "75x"' ;;
  ecc-curves) echo "TPM2_ECC_NIST_P256: 0x3" ;;
  handles-persistent) echo "- 0x81000001" ;;
esac`,
  tpm2_pcrread: `echo "tpm2_pcrread $*" >> "$STUB_LOG"
echo "  sha256:"; echo "    8 : 0x00000000"; echo "    9 : 0x0A00000B"`,
};

function withHost(run) {
  const dir = mkdtempSync(path.join(tmpdir(), "kguard-"));
  try {
    const root = path.join(dir, "root");
    const bin = path.join(dir, "bin");
    const put = (name, text) => {
      const file = path.join(root, name);
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(file, text);
    };
    put("etc/os-release", "NAME=Ubuntu\nID=ubuntu\nID_LIKE=debian\n");
    put("proc/version", `Linux version ${RELEASE} (buildd@lcy02)\n`);
    put(`boot/config-${RELEASE}`, "CONFIG_BPF_LSM=y\nCONFIG_DEBUG_INFO_BTF=y\n");
    put("sys/kernel/btf/vmlinux", "btf");
    put("sys/kernel/security/lockdown", "none [integrity] confidentiality\n");
    put("sys/kernel/security/lsm", `${LSM},bpf`);
    // `test -c` follows links, and creating a device node would need root.
    mkdirSync(path.join(root, "dev"));
    for (const dev of ["tpm0", "tpmrm0"]) symlinkSync("/dev/null", path.join(root, "dev", dev));
    mkdirSync(bin);
    for (const [name, body] of Object.entries(STUBS)) {
      writeFileSync(path.join(bin, name), `#!/usr/bin/env bash\n${body}\n`);
      chmodSync(path.join(bin, name), 0o755);
    }
    const log = path.join(dir, "tpm.log");
    writeFileSync(log, "");
    const exec = (script, env = {}) => {
      const result = spawnSync("bash", [script], {
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${bin}:${process.env.PATH}`,
          KGUARD_SYSROOT: root,
          STUB_LOG: log,
          ...env,
        },
      });
      return { status: result.status, out: result.stdout + result.stderr };
    };
    run({ root, put, log, exec });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("a good host qualifies, and a fake root is labelled as a test run", { skip }, () => {
  withHost(({ exec }) => {
    const { status, out } = exec(QUALIFY);
    assert.equal(status, 0, out);
    assert.match(out, /^QUALIFIED:/m);
    assert.match(out, /TEST RUN, not a verdict/);
    assert.match(out, /\[PASS\] hardware TPM: Nuvoton, vendor string 'NPCT75x'/);
    assert.match(out, /\[INFO\] PCR 8: all zeros/);
    assert.match(out, /\[INFO\] PCR 9: extended/);
    assert.doesNotMatch(out, /\[(FAIL|TODO)\]/);
  });
});

const stepZeroFaults = [
  ["a VM", { FAKE_VIRT: "oracle" }, /\[FAIL\] bare metal: .*'oracle'/],
  ["swtpm", { FAKE_TPM_RAW: "0x49424D00" }, /\[FAIL\] hardware TPM: manufacturer 0x49424D00/],
  ["an unlisted TPM vendor", { FAKE_TPM_RAW: "0x4D534654" }, /\[FAIL\] hardware TPM/],
  ["Secure Boot off", { FAKE_SB: "SecureBoot disabled" }, /\[FAIL\] Secure Boot: .*disabled/],
  [
    "shim validation off while Secure Boot reads enabled",
    { FAKE_SB: "SecureBoot enabled\\nSecureBoot validation is disabled in shim" },
    /\[FAIL\] Secure Boot: shim is not validating/,
  ],
];
for (const [name, env, line] of stepZeroFaults) {
  test(`step 0 stops on ${name}`, { skip }, () => {
    withHost(({ exec }) => {
      const { status, out } = exec(QUALIFY, env);
      assert.equal(status, 1, out);
      assert.match(out, line);
      assert.match(out, /NOT QUALIFIED: 1 check/);
      assert.doesNotMatch(out, /== BPF LSM/, "later checks must not run after a step 0 failure");
    });
  });
}

const fileFaults = [
  ["another distribution", "etc/os-release", "ID=debian\n", /\[FAIL\] Ubuntu: .*'debian'/],
  ["WSL2", "proc/version", "Linux version 6.6-microsoft-standard-WSL2\n", /\[FAIL\] not WSL/],
  ["no resource-managed TPM", "dev/tpmrm0", null, /\[FAIL\] TPM device: \/dev\/tpmrm0/],
  [
    "a kernel without BPF LSM",
    `boot/config-${RELEASE}`,
    "# CONFIG_BPF_LSM is not set\nCONFIG_DEBUG_INFO_BTF=y\n",
    /\[FAIL\] kernel config: CONFIG_BPF_LSM/,
  ],
  ["missing BTF", "sys/kernel/btf/vmlinux", null, /\[FAIL\] kernel BTF/],
  [
    "confidentiality lockdown",
    "sys/kernel/security/lockdown",
    "none integrity [confidentiality]\n",
    /\[FAIL\] lockdown/,
  ],
];
for (const [name, file, content, line] of fileFaults) {
  test(`${name} fails`, { skip }, () => {
    withHost(({ root, put, exec }) => {
      if (content === null) rmSync(path.join(root, file));
      else put(file, content);
      const { status, out } = exec(QUALIFY);
      assert.equal(status, 1, out);
      assert.match(out, line);
    });
  });
}

test("a kernel older than 5.7 and cgroup v1 fail", { skip }, () => {
  withHost(({ put, exec }) => {
    put("boot/config-5.6.19", "CONFIG_BPF_LSM=y\nCONFIG_DEBUG_INFO_BTF=y\n");
    const { status, out } = exec(QUALIFY, { FAKE_RELEASE: "5.6.19", FAKE_CGROUP_FS: "tmpfs" });
    assert.equal(status, 1, out);
    assert.match(out, /\[FAIL\] kernel: 5\.6\.19/);
    assert.match(out, /\[FAIL\] cgroup v2: .*'tmpfs'/);
  });
});

test("bpf missing from the LSM list is a to-do that keeps every existing entry", { skip }, () => {
  withHost(({ put, exec }) => {
    for (const list of [LSM, `${LSM},bpfx`]) {
      put("sys/kernel/security/lsm", list);
      const { status, out } = exec(QUALIFY);
      assert.equal(status, 2, out);
      assert.match(out, /NOT YET QUALIFIED/);
      assert.ok(out.includes(`lsm=${list},bpf\n`), out);
    }
  });
});

test("a check that cannot run is never a pass", { skip }, () => {
  withHost(({ root, exec }) => {
    const tpm = exec(QUALIFY, { FAKE_TPM_ERROR: "1" });
    assert.equal(tpm.status, 2, tpm.out);
    assert.match(tpm.out, /\[TODO\] hardware TPM: tpm2_getcap failed/);
    rmSync(path.join(root, `boot/config-${RELEASE}`));
    const config = exec(QUALIFY);
    assert.equal(config.status, 2, config.out);
    assert.match(config.out, /\[TODO\] kernel config/);
  });
});

test("the TPM is only read, always through /dev/tpmrm0", { skip }, () => {
  withHost(({ log, exec }) => {
    // An inherited TCTI must not redirect the check to a software TPM.
    exec(QUALIFY, { TPM2TOOLS_TCTI: "swtpm:port=2321" });
    const calls = readFileSync(log, "utf8").trim().split("\n");
    assert.ok(calls.length >= 4, calls.join("\n"));
    for (const call of calls) {
      assert.match(call, /^tpm2_(getcap|pcrread) -T device:\/dev\/tpmrm0 /);
    }
  });
  for (const script of [QUALIFY, FIXTURES]) {
    const code = readFileSync(script, "utf8").replace(/^\s*#.*$/gm, "");
    const commands = new Set(code.match(/\btpm2_[a-z]+/g) ?? []);
    for (const command of commands)
      assert.ok(["tpm2_getcap", "tpm2_pcrread"].includes(command), command);
  }
});

test("fixtures are not created unless the host fully qualifies", { skip }, () => {
  withHost(({ root, put, exec }) => {
    const failed = exec(FIXTURES, { FAKE_VIRT: "kvm" });
    assert.equal(failed.status, 1, failed.out);
    assert.match(failed.out, /nothing was created/);
    put("sys/kernel/security/lsm", LSM);
    const pending = exec(FIXTURES);
    assert.equal(pending.status, 1, pending.out);
    assert.match(pending.out, /nothing was created/);
    assert.ok(!existsSync(path.join(root, "srv")));
  });
});
