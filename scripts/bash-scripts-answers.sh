#!/bin/bash
# Advanced System Monitor Script
# Can be run standalone or called from Python

set -euo pipefail

# Configuration
LOG_DIR="/var/log/it_automation"
THRESHOLD_DISK=90
THRESHOLD_CPU=80
THRESHOLD_MEM=90

# Colors for output
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m' # No Color

# Create log directory if it doesn't exist
mkdir -p "$LOG_DIR"

LOG_FILE="$LOG_DIR/system_monitor_$(date +%Y%m%d).log"

# Logging function
log() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG_FILE"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $*" | tee -a "$LOG_FILE"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $*" | tee -a "$LOG_FILE"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $*" | tee -a "$LOG_FILE"
}

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_warning "Some checks require root privileges"
        return 1
    fi
    return 0
}

# Monitor disk space
check_disk_space() {
    log "Checking disk space..."
    
    df -h | grep -vE '^Filesystem|tmpfs|cdrom' | awk '{ print $5 " " $1 " " $6 }' | while read output; do
        usage=$(echo $output | awk '{print $1}' | sed 's/%//g')
        partition=$(echo $output | awk '{print $2}')
        mount=$(echo $output | awk '{print $3}')
        
        if [ $usage -ge $THRESHOLD_DISK ]; then
            log_error "Disk usage critical on $partition ($mount): ${usage}%"
        elif [ $usage -ge 75 ]; then
            log_warning "Disk usage high on $partition ($mount): ${usage}%"
        else
            log "Disk usage OK on $partition ($mount): ${usage}%"
        fi
    done
}

# Monitor CPU usage
check_cpu() {
    log "Checking CPU usage..."
    
    cpu_usage=$(top -bn1 | grep "Cpu(s)" | sed "s/.*, *\([0-9.]*\)%* id.*/\1/" | awk '{print 100 - $1}')
    cpu_usage_int=${cpu_usage%.*}
    
    if [ $cpu_usage_int -ge $THRESHOLD_CPU ]; then
        log_error "CPU usage critical: ${cpu_usage}%"
        log "Top CPU processes:"
        ps aux --sort=-%cpu | head -6 | tee -a "$LOG_FILE"
    elif [ $cpu_usage_int -ge 60 ]; then
        log_warning "CPU usage high: ${cpu_usage}%"
    else
        log_success "CPU usage OK: ${cpu_usage}%"
    fi
}

# Monitor memory usage
check_memory() {
    log "Checking memory usage..."
    
    mem_usage=$(free | grep Mem | awk '{print ($3/$2) * 100.0}')
    mem_usage_int=${mem_usage%.*}
    
    if [ $mem_usage_int -ge $THRESHOLD_MEM ]; then
        log_error "Memory usage critical: ${mem_usage}%"
        log "Top memory processes:"
        ps aux --sort=-%mem | head -6 | tee -a "$LOG_FILE"
    elif [ $mem_usage_int -ge 75 ]; then
        log_warning "Memory usage high: ${mem_usage}%"
    else
        log_success "Memory usage OK: ${mem_usage}%"
    fi
}

# Check for zombie processes
check_zombies() {
    log "Checking for zombie processes..."
    
    zombies=$(ps aux | awk '{if ($8=="Z") print $0}')
    
    if [ -n "$zombies" ]; then
        zombie_count=$(echo "$zombies" | wc -l)
        log_warning "Found $zombie_count zombie process(es):"
        echo "$zombies" | tee -a "$LOG_FILE"
    else
        log_success "No zombie processes found"
    fi
}

# Check system load
check_load() {
    log "Checking system load..."
    
    load_avg=$(uptime | awk -F'load average:' '{print $2}')
    cpu_cores=$(nproc)
    
    log "System load average:$load_avg (CPU cores: $cpu_cores)"
    
    # Get 5-minute load average
    load_5min=$(uptime | awk -F'load average:' '{print $2}' | awk -F, '{print $2}' | tr -d ' ')
    
    # Compare with number of cores (basic check)
    if (( $(echo "$load_5min > $cpu_cores * 2" | bc -l) )); then
        log_error "System load very high!"
    elif (( $(echo "$load_5min > $cpu_cores" | bc -l) )); then
        log_warning "System load elevated"
    else
        log_success "System load normal"
    fi
}

# Check failed systemd services
check_failed_services() {
    log "Checking for failed services..."
    
    failed_services=$(systemctl list-units --state=failed --no-pager --no-legend | awk '{print $1}')
    
    if [ -n "$failed_services" ]; then
        service_count=$(echo "$failed_services" | wc -l)
        log_error "Found $service_count failed service(s):"
        echo "$failed_services" | while read service; do
            log "  - $service"
            systemctl status "$service" --no-pager -n 3 2>&1 | grep -E "Active:|Main PID:|Loaded:" | tee -a "$LOG_FILE"
        done
    else
        log_success "No failed services found"
    fi
}

# Check disk I/O
check_disk_io() {
    log "Checking disk I/O..."
    
    if command -v iostat &> /dev/null; then
        iostat -x 1 2 | tail -n +4 | tee -a "$LOG_FILE"
    else
        log_warning "iostat not installed (install sysstat package)"
    fi
}

# Check open files limit
check_file_handles() {
    log "Checking file handles..."
    
    current_files=$(cat /proc/sys/fs/file-nr | awk '{print $1}')
    max_files=$(cat /proc/sys/fs/file-nr | awk '{print $3}')
    percent_used=$(awk "BEGIN {print ($current_files/$max_files)*100}")
    percent_used_int=${percent_used%.*}
    
    log "Open files: $current_files / $max_files (${percent_used}%)"
    
    if [ $percent_used_int -ge 80 ]; then
        log_error "File handle usage critical"
    elif [ $percent_used_int -ge 60 ]; then
        log_warning "File handle usage high"
    else
        log_success "File handle usage OK"
    fi
}

# Check network connectivity
check_network() {
    log "Checking network connectivity..."
    
    hosts=("8.8.8.8" "1.1.1.1" "google.com")
    
    for host in "${hosts[@]}"; do
        if ping -c 1 -W 2 "$host" &> /dev/null; then
            log_success "Connectivity to $host: OK"
        else
            log_error "Connectivity to $host: FAILED"
        fi
    done
}

check_security_updates() {
    log "Checking security updates..."

    sudo apt update
    apt list --upgradable 2>/dev/null | grep -i security
}

check_system_logs() {
    journalctl -p PRIORITY -n LINES --no-pager
}

# Generate summary report
generate_summary() {
    log "========================================="
    log "System Monitor Summary"
    log "========================================="
    log "Hostname: $(hostname)"
    log "Uptime: $(uptime -p)"
    log "Kernel: $(uname -r)"
    log "Load Average: $(uptime | awk -F'load average:' '{print $2}')"
    log "Logged in users: $(who | wc -l)"
    log "========================================="
}

# Main execution
main() {
    log "========================================="
    log "Starting System Monitor"
    log "========================================="
    
    generate_summary
    check_disk_space
    check_cpu
    check_memory
    check_load
    check_zombies
    check_failed_services
    check_file_handles
    check_network
    
    if check_root; then
        check_disk_io
    fi
    
    log "========================================="
    log "System Monitor Complete"
    log "Log saved to: $LOG_FILE"
    log "========================================="
}

# Run main function
main "$@"