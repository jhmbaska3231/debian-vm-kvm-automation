# kvm/qemu vm toolkit

shell scripts for automated creation and configuration of debian based virtual machines on kvm/qemu hosts, with one isolated network per vm

## features

- **automated network creation**: finds a free bridge name and /24 subnet, including stopped libvirt networks, and rolls back on failure
- **template based vm provisioning**: linked clones or full copies, with automatic disk expansion (lvm or standard partitions, mbr or gpt)
- **firstboot automation**: random hostname, new machine-id, new ssh host keys, filesystem expansion, network check
- **ssh hardening**: your public key is injected into the image, password and root login are disabled, key only drop-in config
- **network isolation**: vms cannot reach the home lan, the host services (except dns/dhcp) or each other
- **vpn friendly**: when the host is connected to mullvad, vm traffic leaves through the tunnel

---

## prerequisites

### host

- a debian based host with:
  ```bash
  sudo apt install qemu-kvm qemu-utils libvirt-clients libvirt-daemon-system libguestfs-tools virtinst ufw openssh-client
  ```
- optional: `bind9-dnsutils` (used for a dns check when creating a network)
- libvirt must use its default iptables firewall backend (the lan block below relies on it)

### qcow2 template

- debian based server/desktop with `openssh-server`, `cloud-guest-utils`, `lvm2`, `e2fsprogs`
- the network config belongs to the template, firstboot only verifies it gets an ipv4 address
  - debian desktop: networkmanager owns the interface, `/etc/network/interfaces` has only loopback
  - ubuntu server: netplan matching `en*`, and `sudo touch /etc/cloud/cloud-init.disabled`

---

## script configuration

edit these variables at the top of `create_debian_vm.sh`

| variable | description |
|---|---|
| TEMPLATE_IMAGE | path to the base qcow2 template |
| NETWORK | libvirt network for this vm (must exist and be running) |
| OS_VARIANT | e.g. debian13 or ubuntu24.04 (`osinfo-query os`) |
| VM_USER | existing user inside the template |
| SSH_PUBKEY_NAME | public key file name in your ~/.ssh |

---

## firewall model

libvirt's iptables chains accept vm forwarding traffic before ufw sees it, so ufw forward rules have no effect. the work is split:

- **libvirt hook**: rejects traffic from each vm bridge to private ranges (10/8, 172.16/12, 192.168/16, 169.254/16). this blocks the home lan and other vm networks
- **ufw**: default deny incoming, plus dns (53) and dhcp (67/udp) from each vm bridge to the host

### install the hook (once)

```bash
sudo mkdir -p /etc/libvirt/hooks
sudo nano /etc/libvirt/hooks/network  # paste the hook script
sudo chmod 755 /etc/libvirt/hooks/network
sudo systemctl restart libvirtd  # shut down all vms first
```

hook script:

```bash
#!/bin/bash
# libvirt network hook: block VM networks from reaching private/LAN ranges.
# libvirt calls it as: network <network_name> <operation> <sub-operation> -
# and passes the network XML on stdin. Never call virsh from a hook (it deadlocks libvirtd).
NETWORK="$1"
OPERATION="$2"

# Every network is protected except libvirt's built-in default network
if [ "$NETWORK" = "default" ]; then
    exit 0
fi

XML=$(cat)
BRIDGE=$(sed -nE "s/.*<bridge name='([^']+)'.*/\1/p" <<< "$XML" | head -n1)
[ -n "$BRIDGE" ] || exit 0

PRIVATE_RANGES="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16"

if [ "$OPERATION" = "started" ]; then
    for range in $PRIVATE_RANGES; do
        iptables -w -C FORWARD -i "$BRIDGE" -d "$range" -j REJECT 2>/dev/null \
            || iptables -w -I FORWARD 1 -i "$BRIDGE" -d "$range" -j REJECT
    done
elif [ "$OPERATION" = "stopped" ]; then
    for range in $PRIVATE_RANGES; do
        iptables -w -D FORWARD -i "$BRIDGE" -d "$range" -j REJECT 2>/dev/null || true
    done
fi
exit 0
```

> notes
> - the hook only runs when a network starts, so restart already running networks (vms shut down) after installing it
> - protects every network except default
> - if `virsh` hangs after installing a hook: `sudo mv /etc/libvirt/hooks/network /etc/libvirt/hooks/network.disabled && sudo systemctl restart libvirtd`
> - check with `sudo iptables -L FORWARD -n -v --line-numbers | head -20`, reject lines for each bridge should sit above LIBVIRT_FWX

---

## usage workflow

```bash
# 1. create an isolated virtual network (one per vm)
sudo ./create_vm_network_normal.sh --name yourvm-net

# 2. add the ufw dns/dhcp rules for the network (also reports whether the hook rules are active)
sudo ./configure_host_ufw_normal.sh --network yourvm-net

# 3. create the vm from a template (edit script variables first)
sudo ./create_debian_vm.sh yourvm yourram yourvcpus yourdisk_gb linked|full
# e.g. sudo ./create_debian_vm.sh yourvm 4096 2 20 linked

# 4. (optional) remove the vm and its network
sudo ./delete_vm_and_cleanup.sh --vm yourvm
```

> notes
> - the network name in step 3 (`NETWORK`) must match step 1, and the network must be running
> - keep one vm per network, vms on the same bridge talk directly and bypass the firewall
> - the script prints the vm ip and an ssh command when it finishes
> - firstboot log inside the vm: `/var/log/firstboot-config.log`

---

## ideal for

- **development environments**: consistent, isolated vm setups
- **homelab**: multiple vms with network segmentation
- **dedicated servers**: repeatable vm provisioning
