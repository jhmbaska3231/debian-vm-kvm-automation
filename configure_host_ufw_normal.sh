#!/bin/bash
# Host UFW firewall configuration script
#
# This script configures UFW for a KVM virtual network:
# - reads the bridge name and subnet from libvirt, so stopped networks work too
# - allows only DNS and DHCP from the VM bridge to the host (no other host services)
# - warns about leftover rules from older versions of this script
# - checks that the libvirt network hook (which blocks VM access to the LAN) is installed and applied
# - turns off UFW's IPv6 handling
# - never starts a libvirt network and never enables UFW over an SSH session without an SSH rule
#
# Note: with libvirt's iptables firewall backend, libvirt accepts VM forwarding traffic before UFW
# sees it, so UFW forward/route rules have no effect. Blocking VMs from the home LAN is done by the
# libvirt hook /etc/libvirt/hooks/network, not by UFW.
#
# Usage: make script executable and run:
# chmod +x configure_host_ufw_normal.sh
# sudo ./configure_host_ufw_normal.sh --network <virtual_network_name>
#
# -------------------------------------------------------------------------------

# Exit on any error, on unset variables, and on failures inside pipelines
set -euo pipefail

HOOK_FILE="/etc/libvirt/hooks/network"

# Function to print formatted messages
print_msg() {
    local type=$1
    local message=$2

    case $type in
        info)
            echo "[INFO] $message"
            ;;
        success)
            echo "[SUCCESS] $message"
            ;;
        warning)
            echo "[WARNING] $message" >&2
            ;;
        error)
            echo "[ERROR] $message" >&2
            ;;
    esac
}

# Check for root privileges
if [ "$EUID" -ne 0 ]; then
    print_msg error "Please run this script as root or with sudo"
    exit 1
fi

# Check for required commands
if ! command -v ufw &>/dev/null; then
    print_msg error "UFW is not installed. Please install it with: sudo apt-get install ufw"
    exit 1
fi
for cmd in virsh ip awk sed grep; do
    if ! command -v "$cmd" &>/dev/null; then
        print_msg error "$cmd command not found. Please install required dependencies."
        exit 1
    fi
done

# Parse command line arguments
TARGET_NETWORK=""

while [[ $# -gt 0 ]]; do
    case $1 in
        --network)
            if [[ -z "${2:-}" || "${2:-}" == --* ]]; then
                print_msg error "Missing network name after --network"
                exit 1
            fi
            TARGET_NETWORK="$2"
            shift 2
            ;;
        *)
            print_msg error "Unknown option: $1"
            echo "Usage: sudo $0 --network NAME"
            exit 1
            ;;
    esac
done

# Validate that a network was specified
if [ -z "$TARGET_NETWORK" ]; then
    print_msg error "Please specify a target network using --network"
    echo "Usage: sudo $0 --network NAME"
    echo "Available networks:"
    virsh net-list --all
    exit 1
fi

# Validate the network name format (same rule as the network creation script)
if ! [[ "$TARGET_NETWORK" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]]; then
    print_msg error "Network name must start with a letter or number and contain only letters, numbers, dashes, and underscores"
    exit 1
fi

# Validate that the specified network exists in libvirt (running or stopped)
if ! virsh net-info "$TARGET_NETWORK" &>/dev/null; then
    print_msg error "Network '$TARGET_NETWORK' does not exist in libvirt"
    echo "Available networks:"
    virsh net-list --all
    exit 1
fi

# -------------------------------------------------------------------------------
# Helpers

# Convert a prefix length (24) to a netmask (255.255.255.0)
prefix_to_mask() {
    local p=$1 i bits m=""
    for i in 0 1 2 3; do
        if [ "$p" -ge 8 ]; then
            bits=255
            p=$((p - 8))
        elif [ "$p" -gt 0 ]; then
            bits=$((256 - (1 << (8 - p))))
            p=0
        else
            bits=0
        fi
        m+="${m:+.}$bits"
    done
    echo "$m"
}

# Convert a netmask (255.255.255.0) to a prefix length (24)
mask_to_prefix() {
    local a b c d octet bits=0
    IFS=. read -r a b c d <<< "$1"
    for octet in "$a" "$b" "$c" "$d"; do
        octet=$((10#$octet))
        while [ "$octet" -gt 0 ]; do
            bits=$((bits + (octet & 1)))
            octet=$((octet >> 1))
        done
    done
    echo "$bits"
}

# Print the network address in CIDR form for an address and a netmask
get_subnet() {
    local ip=$1 mask=$2 i
    local -a ipo=() mo=() no=()
    IFS=. read -r -a ipo <<< "$ip"
    IFS=. read -r -a mo <<< "$mask"
    for i in 0 1 2 3; do
        no[i]=$((10#${ipo[i]} & 10#${mo[i]}))
    done
    echo "${no[0]}.${no[1]}.${no[2]}.${no[3]}/$(mask_to_prefix "$mask")"
}

# Run a ufw command and report whether the rule was added or already existed
# Usage: add_rule "description" <ufw arguments...>
add_rule() {
    local description=$1
    shift
    local output
    if ! output=$(ufw "$@" 2>&1); then
        print_msg error "Failed to add rule: $description"
        echo "$output" >&2
        exit 1
    fi
    if grep -qi "skipping" <<< "$output"; then
        print_msg info "Rule already exists: $description"
    else
        print_msg success "Added rule: $description"
    fi
}

# -------------------------------------------------------------------------------
# Read the bridge, address and subnet from libvirt (works for stopped networks)

NET_XML=$(virsh net-dumpxml "$TARGET_NETWORK")

BRIDGE_NAME=$(sed -nE "s/.*<bridge name='([^']+)'.*/\1/p" <<< "$NET_XML" | head -n1)
if [ -z "$BRIDGE_NAME" ] || ! [[ "$BRIDGE_NAME" =~ ^[a-zA-Z0-9_.-]+$ ]]; then
    print_msg error "Could not determine a valid bridge interface for network: $TARGET_NETWORK"
    exit 1
fi

# First IPv4 <ip ...> line (skip any IPv6 block)
IP_LINE=$(grep -E '<ip ' <<< "$NET_XML" | grep -v "family='ipv6'" | head -n1 || true)
BRIDGE_IP=$(sed -nE "s/.*address='([0-9.]+)'.*/\1/p" <<< "$IP_LINE")
NETMASK=$(sed -nE "s/.*netmask='([0-9.]+)'.*/\1/p" <<< "$IP_LINE")
PREFIX=$(sed -nE "s/.*prefix='([0-9]+)'.*/\1/p" <<< "$IP_LINE")

if [ -z "$BRIDGE_IP" ]; then
    print_msg error "Could not read an IPv4 address for network '$TARGET_NETWORK' from libvirt"
    exit 1
fi
if [ -z "$NETMASK" ]; then
    NETMASK=$(prefix_to_mask "${PREFIX:-24}")
fi
BRIDGE_SUBNET=$(get_subnet "$BRIDGE_IP" "$NETMASK")

# Report the network state (never start it from here)
NET_ACTIVE=false
NET_INFO=$(virsh net-info "$TARGET_NETWORK")
if grep -qE '^Active:[[:space:]]+yes' <<< "$NET_INFO"; then
    NET_ACTIVE=true
    print_msg info "Network '$TARGET_NETWORK' is running"
else
    print_msg warning "Network '$TARGET_NETWORK' is not running. Rules will be added anyway. Start it later with: sudo virsh net-start $TARGET_NETWORK"
fi

print_msg info "Target network: $TARGET_NETWORK (bridge: $BRIDGE_NAME, subnet: $BRIDGE_SUBNET)"

# -------------------------------------------------------------------------------
# Make sure UFW is active

UFW_STATUS=$(ufw status)
if grep -q '^Status: active' <<< "$UFW_STATUS"; then
    print_msg info "UFW is already active"
else
    # Enabling UFW with "deny incoming" blocks new SSH connections, which locks you out of a remote machine
    SSH_SESSION=false
    if command -v ss &>/dev/null && ss -Htn state established '( sport = :22 )' 2>/dev/null | grep -q .; then
        SSH_SESSION=true
    fi
    SSH_RULE=false
    if ufw show added 2>/dev/null | grep -qiE 'openssh|ssh|[ :]22(/| |$)'; then
        SSH_RULE=true
    fi
    if [ "$SSH_SESSION" = true ] && [ "$SSH_RULE" = false ]; then
        print_msg error "UFW is inactive and you are connected over SSH. Enabling it now could lock you out."
        echo "Allow SSH first (adjust the port if needed), then run this script again:"
        echo "  sudo ufw limit 22/tcp"
        exit 1
    fi

    print_msg info "Setting up basic UFW policies..."
    ufw default deny incoming
    ufw default allow outgoing
    ufw --force enable
    print_msg success "UFW enabled with default policies"
    UFW_STATUS=$(ufw status)
fi

# -------------------------------------------------------------------------------
# Warn about leftover rules from older versions of this script

# Old broad rule: lets VMs reach any service on the host
if grep -qF "$BRIDGE_SUBNET" <<< "$UFW_STATUS"; then
    print_msg warning "Found an existing rule mentioning $BRIDGE_SUBNET (the old 'allow from subnet' rule). It lets VMs reach any host service."
    print_msg info "Review it with 'sudo ufw status numbered' and remove it with 'sudo ufw delete <number>'"
fi

# Old forward/route/outbound rules: they have no effect with libvirt's iptables backend
if grep -qE "(FWD|\(out\)).*on ${BRIDGE_NAME}([[:space:]]|\$)" <<< "$UFW_STATUS"; then
    print_msg warning "Found old route/outbound rules for $BRIDGE_NAME. They have no effect and can be deleted."
    print_msg info "Review them with 'sudo ufw status numbered' and remove them with 'sudo ufw delete <number>' (highest number first)"
fi

# -------------------------------------------------------------------------------
# UFW rules: VMs may only use the host's DNS and DHCP (dnsmasq on the bridge)

add_rule "allow DNS from $BRIDGE_NAME to host" \
    allow in on "$BRIDGE_NAME" to any port 53 comment "Allow $TARGET_NETWORK DNS to host"
add_rule "allow DHCP from $BRIDGE_NAME to host" \
    allow in on "$BRIDGE_NAME" to any port 67 proto udp comment "Allow $TARGET_NETWORK DHCP to host"

# -------------------------------------------------------------------------------
# Check the libvirt hook that blocks VMs from the home LAN

if [ -x "$HOOK_FILE" ]; then
    print_msg info "libvirt network hook found: $HOOK_FILE"
else
    print_msg warning "libvirt network hook not found or not executable: $HOOK_FILE"
    print_msg warning "Without it, VMs on $TARGET_NETWORK can reach your router and other LAN devices."
fi

if [ "$NET_ACTIVE" = true ] && command -v iptables &>/dev/null; then
    if iptables -w -C FORWARD -i "$BRIDGE_NAME" -d 192.168.0.0/16 -j REJECT 2>/dev/null; then
        print_msg success "LAN block is active for $BRIDGE_NAME"
    else
        print_msg warning "No LAN block rule found for $BRIDGE_NAME in the FORWARD chain."
        print_msg info "The hook only runs when a network starts. Shut down its VMs, then run:"
        print_msg info "  sudo virsh net-destroy $TARGET_NETWORK && sudo virsh net-start $TARGET_NETWORK"
    fi
fi

# -------------------------------------------------------------------------------
# IPv6: turn off UFW's IPv6 handling

UFW_DEFAULTS="/etc/default/ufw"
if grep -qE '^IPV6=no' "$UFW_DEFAULTS"; then
    print_msg info "UFW IPv6 handling is already disabled"
elif grep -qE '^IPV6=' "$UFW_DEFAULTS"; then
    sed -i 's/^IPV6=.*/IPV6=no/' "$UFW_DEFAULTS"
    print_msg success "Disabled UFW IPv6 handling"
else
    echo "IPV6=no" >> "$UFW_DEFAULTS"
    print_msg success "Added IPV6=no to $UFW_DEFAULTS"
fi

# IPV6=no means UFW creates no IPv6 rules, so IPv6 traffic is not filtered by UFW
if ip -6 -o addr show scope global 2>/dev/null | grep -q .; then
    print_msg warning "This host has a global IPv6 address. With IPV6=no, UFW does not filter IPv6 traffic."
    print_msg info "Set IPV6=yes in $UFW_DEFAULTS, or disable IPv6 with sysctl, if the host is reachable over IPv6."
fi

# Reload UFW to apply changes
print_msg info "Reloading UFW to apply changes..."
ufw reload

echo ""
print_msg success "UFW configuration complete!"
echo ""
echo "Summary:"
echo "Target network: $TARGET_NETWORK"
echo "  - Bridge: $BRIDGE_NAME"
echo "  - Subnet: $BRIDGE_SUBNET"
echo "  - VM to host: DNS and DHCP only (everything else is denied by UFW's default)"
echo "  - VM to LAN: blocked by the libvirt hook ($HOOK_FILE), not by UFW"
echo "UFW IPv6 handling: disabled"
echo ""
echo "Verify configuration: sudo ufw status numbered"

exit 0
