# Hypervisor and Virtual Machine Configurations (VMware, VirtualBox, QEMU/libvirt, Hyper-V)

`org.martyrdom.vm.configs` is an opt-in offline forensic technique for parsing VMware `.vmx`, VirtualBox `.vbox` and `VirtualBox.xml`, QEMU/libvirt domain XML, and Hyper-V XML virtual machine configuration files.

## Capabilities

- **VMware `.vmx`**: Extracts `displayName`, `guestOS`, `memsize`, `numvcpus`, virtual disks and ISO images (`*.fileName`), shared folders (`sharedFolder*.hostPath` and `guestName`), and network adapters (`ethernet*.generatedAddress`, `address`, `connectionType`).
- **VirtualBox `.vbox` and `VirtualBox.xml`**: Extracts `<Machine>` attributes (`name`, `OSType`, `uuid`, `lastStateChange`), `<Memory RAMSize>`, `<HardDisk location>`, `<SharedFolder name hostPath>`, `<Adapter MACAddress>`, and global `<MachineEntry src>` registrations.
- **QEMU/libvirt XML**: Extracts `<name>`, `<uuid>`, `<memory>`, `<vcpu>`, `<disk><source file>`, `<interface><mac address>`, and `<filesystem><source dir>`.
- **Hyper-V XML (UTF-16LE or UTF-8)**: Extracts VM name, global ID, memory, processor count, `.vhd`/`.vhdx`/`.iso` disk paths, and network switches/MAC addresses.
- Emits `vm.configuration` (`category: "system"`, `sensitivity: "private"`).

## Ephemeral configuration

Accepted `start.config` fields:

- `maxInputBytes` (optional integer, `1..=4194304`, default `4194304`)
- `maxRecords` (optional integer, `1..=100000`, default `100000`)
