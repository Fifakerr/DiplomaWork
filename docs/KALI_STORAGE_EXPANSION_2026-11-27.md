# Kali storage expansion on V:

On 27 November 2026, after V: was enlarged, the powered-off `kali` VM had
a 40 GiB disk with an active snapshot. A full clone of its current state was
created as `kali-expanded-60gb` in `V:\VirtualBox VMs\kali-expanded-60gb`.
The original `kali` VM and its snapshot remain intact and powered off.
The clone has an independent, dynamically allocated VDI on V:, without a
snapshot dependency on the original disk on D:.

The cloned VDI's logical capacity was increased from 40 to 60 GiB. Its
existing ext4 root (`/dev/sda1`, about 38 GiB) and swap (`/dev/sda5`, about
2.1 GiB) were left unchanged. The newly available tail of the disk became
`/dev/sda3`, a 20 GiB ext4 data partition labelled `diploma-data`. Its UUID
is `9dc18a74-b7f8-4208-9b5d-5dba08d651b1`. It is mounted persistently at
`/mnt/diploma-data` through `/etc/fstab`; `~/DiplomaData` points to it for
the `kali` user. A partition-table backup was saved inside the clone as
`/home/kali/partition-table-before-20261127.sfdisk` before creating `sda3`.

Verification after a full shutdown and boot:

| Check | Observed result |
|---|---|
| Virtual disk capacity | 60 GiB |
| Root filesystem | 38 GiB total, about 21 GiB available |
| New data filesystem | 20 GiB total, about 20 GiB available at `/mnt/diploma-data` |
| Persistence | `findmnt` showed `/dev/sda3` mounted after reboot |
| Write access | `kali` successfully created and removed a test file |
| Swap | Original 2.1 GiB swap still active |
| VM state after verification | Both original and clone powered off |

The host still has 7.63 GiB physical RAM and each VM is configured for
4 GiB. RAM was not increased because disk capacity does not add physical
memory. The new partition is data space, not extra free space on the root
filesystem or on `/var/ossec`. This operation does not make an all-in-one
Wazuh deployment suitable for this host or establish support for Kali.

The [VirtualBox command reference](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/vboxmanage.html)
describes `clonevm --mode=machine` as cloning the current state without
snapshots and `modifymedium --resize` as changing virtual capacity while
leaving guest partition management to the guest OS.
