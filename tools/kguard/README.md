# kguard

Host tooling for Orion Kernel Guard milestone 1, build step 1: confirm the
machine can run the guard, then create the test fixtures. There is no guard here
yet: no BPF program, daemon, record format or verifier.

Run on the target machine, booted into its native Ubuntu:

```bash
sudo apt install tpm2-tools mokutil
sudo tools/kguard/qualify-host.sh     # read-only
sudo tools/kguard/setup-fixtures.sh   # only proceeds if the first one exits 0
```

## qualify-host.sh

| Exit | Meaning                                                                    |
| ---- | -------------------------------------------------------------------------- |
| 0    | Native Ubuntu, hardware TPM, Secure Boot and BPF LSM are all confirmed     |
| 1    | A required check failed. Stop: no later build step applies to this machine |
| 2    | Nothing failed, but a check could not run, or BPF LSM is not switched on   |

Ubuntu normally leaves `bpf` out of its LSM list, so expect exit 2 the first
time. The script prints the exact `lsm=` value to add, built from the live list;
it does not edit GRUB itself.

It changes nothing. The only TPM commands are `tpm2_getcap` and `tpm2_pcrread`,
always through `/dev/tpmrm0`. The last section reports facts later steps need
(P-256 support, PCRs 8 and 9, readable IMA policy, persistent handles already in
use) and never affects the verdict.

The checks rely on what the running system reports about itself. They catch the
wrong machine, not a machine set up to lie.

## setup-fixtures.sh

Creates what is missing and never overwrites:

- user `kguard-work`: no login shell, no home, no extra groups;
- `/srv/kguard/protected/secret.txt`, root-owned, mode 0644, so file permissions
  allow the read and only the guard can refuse it;
- cgroup `/sys/fs/cgroup/kguard/workload`, root-owned. Cgroups do not survive a
  reboot, so run the script again after each boot.

It then checks that `kguard-work` can read the secret, and prints the filesystem
UUID and inode the guard policy pins.

To undo:

```bash
sudo rmdir /sys/fs/cgroup/kguard/workload /sys/fs/cgroup/kguard
sudo rm -r /srv/kguard
sudo userdel kguard-work
```

## Not covered yet

The IMA policy, the attestation key, the golden PCR values and the IMA allowlist
are also host setup. They come with the attestation step.

## Tests

```bash
node --test tools/kguard/kguard.test.mjs
```

Linux only. They use stub commands and a fake file tree, so they prove the
checks' logic, not any real host.
