#!/bin/bash
# Delete VM and network cleanup script
#
# This script removes a single VM and its dedicated libvirt network:
# - detects the VM's network, bridge and subnet (read from libvirt XML, works for stopped networks)
# - refuses to continue if another VM uses the network or depends on the VM's disk
# - shows exactly what will be deleted and requires typing the VM name to confirm
# - stops the VM, deletes its snapshots, undefines it and deletes its qcow2 disk(s)
#   (only .qcow2 files inside the libvirt images directory; ISOs and other files are never touched)
# - destroys and undefines the network, removes leftover dnsmasq files
# - removes the UFW rules that belong to the network (matched by bridge, network name or subnet)
# - verifies the result, including that the libvirt hook removed its FORWARD rules
#
# Usage: make script executable and run:
# chmod +x delete_vm_and_cleanup.sh
# sudo ./delete_vm_and_cleanup.sh --vm <VM_name>
#
# -------------------------------------------------------------------------------

# No "set -e": cleanup must keep going after a partial failure, so every step is checked explicitly
set -uo pipefail

IMAGES_DIR="/var/lib/libvirt/images"
DNSMASQ_DIR="/var/lib/libvirt/dnsmasq"
LOG_DIR="/var/log/vm_management"
LOG_FILE="$LOG_DIR/vm_cleanup_$(date +%Y%m%d_%H%M%S).log"

# Check for root privileges
if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] Please run this script as root or with sudo" >&2
    exit 1
fi

mkdir -p "$LOG_DIR"
chmod 750 "$LOG_DIR"
: > "$LOG_FILE"
chmod 640 "$LOG_FILE"
trap 'echo "Log file: $LOG_FILE"' EXIT

# -------------------------------------------------------------------------------
# Helpers

# Print a formatted message to the terminal and the log
print_msg() {
    local type=$1
    local message=$2
    local line
    case $type in
        info)    line="[INFO] $message" ;;
        success) line="[SUCCESS] $message" ;;
        warning) line="[WARNING] $message" ;;
        error)   line="[ERROR] $message" ;;
        *)       line="$message" ;;
    esac
    if [ "$type" = warning ] || [ "$type" = error ]; then
        echo "$line" >&2
    else
        echo "$line"
    fi
    echo "$line" >> "$LOG_FILE"
}

# Print a plain line to the terminal and the log
say() {
    echo "$1"
    echo "$1" >> "$LOG_FILE"
}

# Escape a string for use inside an extended regex
ere_escape() {
    sed 's/[].[\\^$*+?(){}|]/\\&/g' <<< "$1"
}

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

# Succeeds if a defined libvirt network (other than the one just removed) uses this bridge name
bridge_used_by_defined_network() {
    local bridge=$1 net b
    while read -r net; do
        [ -n "$net" ] || continue
        b=$(virsh net-dumpxml "$net" 2>/dev/null | sed -nE "s/.*<bridge name='([^']+)'.*/\1/p" | head -n1)
        if [ "$b" = "$bridge" ]; then
            return 0
        fi
    done < <(virsh net-list --all --name 2>/dev/null)
    return 1
}

# Succeeds if a UFW rule line belongs to this VM's network (uses PAT_* set later)
rule_matches() {
    local text=$1
    if [ -n "$PAT_BRIDGE" ] && grep -qE "$PAT_BRIDGE" <<< "$text"; then return 0; fi
    if [ -n "$PAT_NET" ] && grep -qE "$PAT_NET" <<< "$text"; then return 0; fi
    if [ -n "$PAT_SUBNET" ] && grep -qE "$PAT_SUBNET" <<< "$text"; then return 0; fi
    return 1
}

# Fill UFW_MATCH_NUMS and UFW_MATCH_TEXT with the rules that belong to this network
collect_ufw_rules() {
    UFW_MATCH_NUMS=()
    UFW_MATCH_TEXT=()
    local status line num text
    status=$(ufw status numbered 2>/dev/null) || return 0
    while IFS= read -r line; do
        # Rule lines look like "[ 1] ..." or "[12] ..."
        if [[ "$line" =~ ^\[[[:space:]]*([0-9]+)\][[:space:]]*(.*)$ ]]; then
            num="${BASH_REMATCH[1]}"
            text="${BASH_REMATCH[2]}"
            if rule_matches "$text"; then
                UFW_MATCH_NUMS+=("$num")
                UFW_MATCH_TEXT+=("$text")
            fi
        fi
    done <<< "$status"
}

log_msg="Command: $0 $*"
echo "====== VM Cleanup Script Started at $(date) ======" >> "$LOG_FILE"
echo "$log_msg" >> "$LOG_FILE"

# Check for required commands
for cmd in virsh qemu-img ufw grep awk sed realpath; do
    if ! command -v "$cmd" &>/dev/null; then
        print_msg error "$cmd command not found. Please install required dependencies."
        exit 1
    fi
done

# -------------------------------------------------------------------------------
# Parse and validate arguments

VM_NAME=""

while [[ $# -gt 0 ]]; do
    case $1 in
        --vm)
            if [[ -z "${2:-}" || "${2:-}" == --* ]]; then
                print_msg error "Missing VM name after --vm"
                exit 1
            fi
            VM_NAME="$2"
            shift 2
            ;;
        *)
            print_msg error "Unknown option: $1"
            echo "Usage: sudo $0 --vm <VM_name>"
            exit 1
            ;;
    esac
done

if [ -z "$VM_NAME" ]; then
    print_msg error "Please specify a VM name using --vm"
    echo "Usage: sudo $0 --vm <VM_name>"
    exit 1
fi

if [[ ! "$VM_NAME" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}$ ]]; then
    print_msg error "VM name must be 1-63 characters: letters, numbers, dashes, underscores, not starting with a dash"
    exit 1
fi

# The confirmation prompt needs a terminal (there is deliberately no way to skip it)
if [ ! -t 0 ]; then
    print_msg error "This script asks for confirmation and must be run from an interactive terminal"
    exit 1
fi

if ! virsh list --all &>/dev/null; then
    print_msg error "Cannot query libvirt. Is libvirtd running?"
    exit 1
fi

if ! virsh dominfo "$VM_NAME" &>/dev/null; then
    print_msg error "VM '$VM_NAME' does not exist in libvirt"
    print_msg info "Available VMs:"
    virsh list --all | tee -a "$LOG_FILE"
    exit 1
fi

# -------------------------------------------------------------------------------
# Inspect the VM: network, other VMs, disks, snapshots

VM_STATE=$(virsh domstate "$VM_NAME" 2>/dev/null || echo "unknown")

mapfile -t VM_NETWORKS < <(virsh domiflist "$VM_NAME" 2>/dev/null | awk 'NR>2 && $2=="network" {print $3}' | sort -u)

NETWORK=""
SKIP_NETWORK=false
if [ ${#VM_NETWORKS[@]} -gt 1 ]; then
    print_msg error "VM '$VM_NAME' uses several networks: ${VM_NETWORKS[*]}"
    print_msg error "Each VM should have exactly one dedicated network. Inspect and clean up manually."
    exit 1
elif [ ${#VM_NETWORKS[@]} -eq 1 ]; then
    NETWORK="${VM_NETWORKS[0]}"
    if [[ ! "$NETWORK" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]]; then
        print_msg error "Unexpected network name '$NETWORK', refusing to continue"
        exit 1
    fi
    if [ "$NETWORK" = "default" ]; then
        print_msg warning "The VM uses the default network. The network and its rules will not be touched."
        SKIP_NETWORK=true
    fi
else
    print_msg warning "VM '$VM_NAME' has no libvirt network interface, only the VM and its disks will be removed"
    SKIP_NETWORK=true
fi

mapfile -t OTHER_VMS < <(virsh list --all --name 2>/dev/null | sed '/^$/d' | grep -vxF -- "$VM_NAME" || true)

# Refuse if another VM uses the network
if [ -n "$NETWORK" ] && [ "$SKIP_NETWORK" = false ]; then
    SHARING=()
    for other in "${OTHER_VMS[@]}"; do
        if virsh domiflist "$other" 2>/dev/null | awk -v n="$NETWORK" 'NR>2 && $2=="network" && $3==n {found=1} END {exit !found}'; then
            SHARING+=("$other")
        fi
    done
    if [ ${#SHARING[@]} -gt 0 ]; then
        print_msg error "Network '$NETWORK' is also used by: ${SHARING[*]}"
        print_msg error "Each VM should have its own network. Delete or move those VMs first."
        exit 1
    fi
fi

# Network details from the libvirt XML (works for stopped networks too)
NET_DEFINED=false
NET_ACTIVE=false
BRIDGE_NAME=""
BRIDGE_SUBNET=""
if [ -n "$NETWORK" ] && [ "$SKIP_NETWORK" = false ]; then
    if virsh net-info "$NETWORK" &>/dev/null; then
        NET_DEFINED=true
        NET_INFO=$(virsh net-info "$NETWORK")
        if grep -qE '^Active:[[:space:]]+yes' <<< "$NET_INFO"; then
            NET_ACTIVE=true
        fi
        NET_XML=$(virsh net-dumpxml "$NETWORK")
        BRIDGE_NAME=$(sed -nE "s/.*<bridge name='([^']+)'.*/\1/p" <<< "$NET_XML" | head -n1)
        if [ -n "$BRIDGE_NAME" ] && [[ ! "$BRIDGE_NAME" =~ ^[a-zA-Z0-9_.-]+$ ]]; then
            print_msg error "Unexpected bridge name '$BRIDGE_NAME', refusing to continue"
            exit 1
        fi
        IP_LINE=$(grep -E '<ip ' <<< "$NET_XML" | grep -v "family='ipv6'" | head -n1 || true)
        BRIDGE_IP=$(sed -nE "s/.*address='([0-9.]+)'.*/\1/p" <<< "$IP_LINE")
        NETMASK=$(sed -nE "s/.*netmask='([0-9.]+)'.*/\1/p" <<< "$IP_LINE")
        PREFIX=$(sed -nE "s/.*prefix='([0-9]+)'.*/\1/p" <<< "$IP_LINE")
        if [ -n "$BRIDGE_IP" ]; then
            if [ -z "$NETMASK" ]; then
                NETMASK=$(prefix_to_mask "${PREFIX:-24}")
            fi
            BRIDGE_SUBNET=$(get_subnet "$BRIDGE_IP" "$NETMASK")
        fi
    else
        print_msg warning "Network '$NETWORK' is referenced by the VM but not defined in libvirt"
    fi
fi

# Patterns used to find this network's UFW rules (boundaries stop virbr1 matching virbr10)
PAT_BRIDGE=""
PAT_NET=""
PAT_SUBNET=""
if [ -n "$BRIDGE_NAME" ]; then
    PAT_BRIDGE="(^|[^A-Za-z0-9_-])$(ere_escape "$BRIDGE_NAME")([^A-Za-z0-9_-]|\$)"
fi
if [ -n "$NETWORK" ] && [ "$SKIP_NETWORK" = false ]; then
    PAT_NET="(^|[^A-Za-z0-9_-])$(ere_escape "$NETWORK")([^A-Za-z0-9_-]|\$)"
fi
if [ -n "$BRIDGE_SUBNET" ]; then
    PAT_SUBNET="(^|[^0-9.])$(ere_escape "$BRIDGE_SUBNET")([^0-9]|\$)"
fi

# Disks: only .qcow2 disk images inside the images directory are deleted
DISKS_DELETE=()
DISK_BACKING=()
KEEP_FILES=()
while read -r d_type d_device d_target d_source; do
    if [ -z "${d_source:-}" ] || [ "$d_source" = "-" ]; then
        continue
    fi
    if [ "$d_type" != "file" ] || [ "$d_device" != "disk" ]; then
        KEEP_FILES+=("$d_source (device type: $d_device)")
        continue
    fi
    resolved=$(realpath -m -- "$d_source")
    if [[ "$resolved" != "$IMAGES_DIR"/*.qcow2 ]]; then
        KEEP_FILES+=("$d_source (not a .qcow2 file inside $IMAGES_DIR)")
        continue
    fi
    DISKS_DELETE+=("$resolved")
    backing=$(qemu-img info --force-share "$resolved" 2>/dev/null | sed -n 's/^backing file: //p' | sed 's/ (actual path:.*//' | head -n1)
    DISK_BACKING+=("${backing:-}")
done < <(virsh domblklist --details "$VM_NAME" 2>/dev/null | tail -n +3)

# Refuse if another VM uses one of these disks, or has a disk that is backed by one of them
for other in "${OTHER_VMS[@]}"; do
    while read -r o_type o_device o_target o_source; do
        if [ "${o_device:-}" != "disk" ] || [ -z "${o_source:-}" ] || [ "$o_source" = "-" ]; then
            continue
        fi
        o_backing=$(qemu-img info --force-share "$o_source" 2>/dev/null | sed -n 's/^backing file: //p' | sed 's/ (actual path:.*//' | head -n1)
        for disk in "${DISKS_DELETE[@]}"; do
            if [ "$o_source" = "$disk" ] || [ "${o_backing:-}" = "$disk" ]; then
                print_msg error "VM '$other' depends on '$disk' (shared disk or linked clone). Delete '$other' first."
                exit 1
            fi
        done
    done < <(virsh domblklist --details "$other" 2>/dev/null | tail -n +3)
done

# Snapshots
mapfile -t SNAPSHOTS < <(virsh snapshot-list "$VM_NAME" --name 2>/dev/null | sed '/^$/d')

# UFW rules
UFW_ACTIVE=false
UFW_MATCH_NUMS=()
UFW_MATCH_TEXT=()
if [ -n "$NETWORK" ] && [ "$SKIP_NETWORK" = false ]; then
    if ufw status 2>/dev/null | grep -q '^Status: active'; then
        UFW_ACTIVE=true
        collect_ufw_rules
    fi
fi

# -------------------------------------------------------------------------------
# Show what will happen and ask for confirmation

say ""
say "================ The following will be PERMANENTLY deleted ================"
say "VM: $VM_NAME (state: $VM_STATE)"
if [ "$VM_STATE" != "shut off" ]; then
    say "  - the VM is not stopped and will be shut down first"
fi

if [ ${#SNAPSHOTS[@]} -gt 0 ]; then
    say "Snapshots (${#SNAPSHOTS[@]}):"
    for s in "${SNAPSHOTS[@]}"; do
        say "  - $s"
    done
fi

say "Disk files:"
if [ ${#DISKS_DELETE[@]} -eq 0 ]; then
    say "  (none)"
fi
for i in "${!DISKS_DELETE[@]}"; do
    say "  - ${DISKS_DELETE[$i]}"
    if [ -n "${DISK_BACKING[$i]}" ]; then
        say "      linked clone, the base image is kept: ${DISK_BACKING[$i]}"
    fi
done

if [ ${#KEEP_FILES[@]} -gt 0 ]; then
    say "Files that will NOT be deleted:"
    for f in "${KEEP_FILES[@]}"; do
        say "  - $f"
    done
fi

if [ -n "$NETWORK" ] && [ "$SKIP_NETWORK" = false ]; then
    say "Network: $NETWORK"
    say "  - bridge: ${BRIDGE_NAME:-unknown}, subnet: ${BRIDGE_SUBNET:-unknown}, state: $([ "$NET_ACTIVE" = true ] && echo running || echo stopped)"
    say "  - the network will be stopped and undefined, leftover dnsmasq files removed"
    if [ "$UFW_ACTIVE" = true ]; then
        if [ ${#UFW_MATCH_NUMS[@]} -gt 0 ]; then
            say "UFW rules (${#UFW_MATCH_NUMS[@]}):"
            for i in "${!UFW_MATCH_NUMS[@]}"; do
                say "  - [${UFW_MATCH_NUMS[$i]}] ${UFW_MATCH_TEXT[$i]}"
            done
        else
            say "UFW rules: none found for this network"
        fi
    else
        say "UFW rules: UFW is not active, rules are not touched"
    fi
elif [ "$SKIP_NETWORK" = true ]; then
    say "Network: nothing will be deleted (default network or no libvirt network)"
fi
say "============================================================================"
say ""

read -r -p "Type the VM name ($VM_NAME) to confirm, anything else cancels: " ANSWER
echo "Confirmation answer: $ANSWER" >> "$LOG_FILE"
if [ "$ANSWER" != "$VM_NAME" ]; then
    print_msg info "Cancelled, nothing was deleted"
    exit 0
fi

# -------------------------------------------------------------------------------
# Step 1: stop the VM

echo ""
print_msg info "----- STEP 1: Stopping the VM -----"
VM_STATE=$(virsh domstate "$VM_NAME" 2>/dev/null || echo "unknown")
if [ "$VM_STATE" = "shut off" ]; then
    print_msg info "VM is already stopped"
else
    if [ "$VM_STATE" = "running" ]; then
        print_msg info "Requesting a graceful shutdown (waiting up to 30 seconds)..."
        virsh shutdown "$VM_NAME" >> "$LOG_FILE" 2>&1 || true
        for ((i = 0; i < 30; i++)); do
            if [ "$(virsh domstate "$VM_NAME" 2>/dev/null)" = "shut off" ]; then
                break
            fi
            sleep 1
        done
    fi
    if [ "$(virsh domstate "$VM_NAME" 2>/dev/null)" != "shut off" ]; then
        print_msg warning "VM did not shut down gracefully, forcing it off"
        if ! virsh destroy "$VM_NAME" >> "$LOG_FILE" 2>&1; then
            print_msg error "Could not stop the VM, nothing was deleted"
            exit 1
        fi
    fi
    print_msg success "VM stopped"
fi

# -------------------------------------------------------------------------------
# Step 2: snapshots

if [ ${#SNAPSHOTS[@]} -gt 0 ]; then
    echo ""
    print_msg info "----- STEP 2: Deleting snapshots -----"
    for snap in "${SNAPSHOTS[@]}"; do
        if virsh snapshot-delete "$VM_NAME" "$snap" >> "$LOG_FILE" 2>&1; then
            print_msg success "Snapshot '$snap' deleted"
        else
            print_msg error "Failed to delete snapshot '$snap', stopping before the VM is removed"
            exit 1
        fi
    done
fi

# -------------------------------------------------------------------------------
# Step 3: VM and disks

echo ""
print_msg info "----- STEP 3: Deleting the VM and its disks -----"
if ! OUT=$(virsh undefine "$VM_NAME" --managed-save --snapshots-metadata 2>&1); then
    # A UEFI VM also needs --nvram
    if ! OUT=$(virsh undefine "$VM_NAME" --managed-save --snapshots-metadata --nvram 2>&1); then
        print_msg error "Failed to undefine VM: $OUT"
        exit 1
    fi
fi
print_msg success "VM undefined"

for disk in "${DISKS_DELETE[@]}"; do
    if [ -f "$disk" ]; then
        if rm -f -- "$disk"; then
            print_msg success "Removed disk: $disk"
        else
            print_msg error "Failed to delete disk: $disk"
        fi
    fi
done

# -------------------------------------------------------------------------------
# Step 4: network

if [ -n "$NETWORK" ] && [ "$SKIP_NETWORK" = false ]; then
    echo ""
    print_msg info "----- STEP 4: Deleting the network -----"
    if [ "$NET_DEFINED" = true ]; then
        if [ "$NET_ACTIVE" = true ]; then
            if virsh net-destroy "$NETWORK" >> "$LOG_FILE" 2>&1; then
                print_msg success "Network stopped (the libvirt hook removes its FORWARD rules)"
            else
                print_msg warning "Could not stop network '$NETWORK'"
            fi
        fi
        virsh net-autostart --disable "$NETWORK" >> "$LOG_FILE" 2>&1 || true
        if OUT=$(virsh net-undefine "$NETWORK" 2>&1); then
            print_msg success "Network undefined"
        else
            print_msg warning "Could not undefine network: $OUT"
        fi
    else
        print_msg info "Network is not defined in libvirt, nothing to remove"
    fi

    # Leftover dnsmasq files (named after the network and after the bridge)
    if ! virsh net-info "$NETWORK" &>/dev/null; then
        for f in "$DNSMASQ_DIR/$NETWORK.conf" "$DNSMASQ_DIR/$NETWORK.hostsfile" "$DNSMASQ_DIR/$NETWORK.addnhosts"; do
            if [ -f "$f" ]; then
                if rm -f -- "$f"; then
                    print_msg success "Removed leftover file: $f"
                else
                    print_msg warning "Could not remove: $f"
                fi
            fi
        done
        if [ -n "$BRIDGE_NAME" ] && ! bridge_used_by_defined_network "$BRIDGE_NAME"; then
            for f in "$DNSMASQ_DIR/$BRIDGE_NAME.macs" "$DNSMASQ_DIR/$BRIDGE_NAME.status"; do
                if [ -f "$f" ]; then
                    if rm -f -- "$f"; then
                        print_msg success "Removed leftover file: $f"
                    else
                        print_msg warning "Could not remove: $f"
                    fi
                fi
            done
        fi
    fi

    # ---------------------------------------------------------------------------
    # Step 5: UFW rules (collected again so the rule numbers are current)

    echo ""
    print_msg info "----- STEP 5: Removing UFW rules -----"
    if [ "$UFW_ACTIVE" = false ]; then
        print_msg info "UFW is not active, skipping"
    else
        collect_ufw_rules
        if [ ${#UFW_MATCH_NUMS[@]} -eq 0 ]; then
            print_msg info "No UFW rules found for this network"
        else
            # Delete from the highest number down, so the remaining numbers stay valid
            mapfile -t SORTED_NUMS < <(printf '%s\n' "${UFW_MATCH_NUMS[@]}" | sort -rn)
            for n in "${SORTED_NUMS[@]}"; do
                if ufw --force delete "$n" >> "$LOG_FILE" 2>&1; then
                    print_msg success "Deleted UFW rule #$n"
                else
                    print_msg error "Failed to delete UFW rule #$n"
                fi
            done
        fi
    fi
fi

# -------------------------------------------------------------------------------
# Verification

echo ""
print_msg info "----- Verification -----"
ISSUES=()

if virsh dominfo "$VM_NAME" &>/dev/null; then
    ISSUES+=("VM '$VM_NAME' still exists")
fi

for disk in "${DISKS_DELETE[@]}"; do
    if [ -f "$disk" ]; then
        ISSUES+=("disk file still exists: $disk")
    fi
done

if [ -n "$NETWORK" ] && [ "$SKIP_NETWORK" = false ]; then
    if virsh net-info "$NETWORK" &>/dev/null; then
        ISSUES+=("network '$NETWORK' still exists")
    fi
    if [ -f "/etc/libvirt/qemu/networks/$NETWORK.xml" ]; then
        ISSUES+=("network definition still present: /etc/libvirt/qemu/networks/$NETWORK.xml")
    fi

    if [ "$UFW_ACTIVE" = true ]; then
        collect_ufw_rules
        if [ ${#UFW_MATCH_NUMS[@]} -gt 0 ]; then
            ISSUES+=("${#UFW_MATCH_NUMS[@]} UFW rule(s) for this network remain (check: sudo ufw status numbered)")
        fi
    fi

    if [ -n "$BRIDGE_NAME" ] && command -v iptables &>/dev/null; then
        IPT_RULES=$(iptables -w -S 2>/dev/null || true)
        if grep -qE "(^|[^A-Za-z0-9_-])$(ere_escape "$BRIDGE_NAME")([^A-Za-z0-9_-]|\$)" <<< "$IPT_RULES"; then
            ISSUES+=("iptables rules mentioning $BRIDGE_NAME remain (check: sudo iptables -S | grep $BRIDGE_NAME)")
        fi
    fi
    if [ -n "$BRIDGE_NAME" ] && ip link show "$BRIDGE_NAME" &>/dev/null; then
        ISSUES+=("bridge interface $BRIDGE_NAME still exists")
    fi
fi

if [ ${#ISSUES[@]} -gt 0 ]; then
    print_msg warning "Cleanup finished with issues:"
    for issue in "${ISSUES[@]}"; do
        print_msg warning "- $issue"
    done
    exit 1
fi

print_msg success "Cleanup completed successfully"
print_msg success "- VM '$VM_NAME' and its disk file(s) removed"
if [ -n "$NETWORK" ] && [ "$SKIP_NETWORK" = false ]; then
    print_msg success "- Network '$NETWORK', its UFW rules and leftover files removed"
fi
for i in "${!DISKS_DELETE[@]}"; do
    if [ -n "${DISK_BACKING[$i]}" ]; then
        print_msg info "- Base image preserved: ${DISK_BACKING[$i]}"
    fi
done

exit 0
