#!/usr/bin/env python3
"""
MajidScan - Advanced Network Scanning Tool
Inspired by Nmap, designed for Termux
Author: Majid iftikahr
Version: 1.0.0
"""

import socket
import sys
import json
import time
import argparse
import threading
import subprocess
from datetime import datetime
from colorama import Fore, Style, init
import requests

# Initialize colorama
init(autoreset=True)

class Colors:
    HEADER = Fore.CYAN + Style.BRIGHT
    OKBLUE = Fore.BLUE
    OKGREEN = Fore.GREEN
    WARNING = Fore.YELLOW
    FAIL = Fore.RED
    ENDC = Style.RESET_ALL
    BOLD = Style.BRIGHT

class MajidScan:
    def __init__(self):
        self.target = ""
        self.ports = []
        self.timeout = 1
        self.threads = 50
        self.verbose = False
        self.service_detection = False
        self.os_detection = False
        self.host_discovery = False
        self.output_file = None
        self.results = {
            "target": "",
            "scan_time": "",
            "ports": [],
            "host_discovery": [],
            "os_info": {},
            "service_info": {}
        }
        
    def print_banner(self):
        print(f"""
{Colors.HEADER}
╔═══════════════════════════════════════════════════╗
║                                                   ║
▗▖  ▗▖ ▗▄▖    ▗▖▗▄▄▄▖▗▄▄▄  
▐▛▚▞▜▌▐▌ ▐▌   ▐▌  █  ▐▌  █ 
▐▌  ▐▌▐▛▀▜▌   ▐▌  █  ▐▌  █ 
▐▌  ▐▌▐▌ ▐▌▗▄▄▞▘▗▄█▄▖▐▙▄▄▀ 
                           
                           
                           
                                                   
                                                        ║
║                                                   ║
║         Advanced Network Scanner for Termux       ║
║                   Version 1.0.0                   ║
║                                                   ║
╚═══════════════════════════════════════════════════╝
{Colors.ENDC}
        """)
    
    def resolve_hostname(self, hostname):
        """Resolve hostname to IP address"""
        try:
            return socket.gethostbyname(hostname)
        except socket.gaierror:
            return None
    
    def get_service_name(self, port, protocol="tcp"):
        """Common port to service mapping"""
        services = {
            20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet",
            25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
            69: "TFTP", 80: "HTTP", 110: "POP3", 119: "NNTP",
            123: "NTP", 135: "MSRPC", 137: "NetBIOS-NS", 138: "NetBIOS-DGM",
            139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 162: "SNMP-TRAP",
            194: "IRC", 389: "LDAP", 443: "HTTPS", 445: "SMB",
            465: "SMTPS", 514: "Syslog", 515: "LPD", 587: "Submission",
            636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
            1433: "MSSQL", 1434: "MSSQL-UDP", 1521: "Oracle", 1723: "PPTP",
            2049: "NFS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
            5900: "VNC", 5901: "VNC-1", 6379: "Redis", 8080: "HTTP-Proxy",
            8443: "HTTPS-Alt", 9000: "PHP-FPM", 9200: "Elasticsearch",
            11211: "Memcached", 27017: "MongoDB"
        }
        return services.get(port, "unknown")
    
    def detect_service_version(self, ip, port):
        """Attempt to detect service version"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Send generic probes for common services
            probes = {
                "HTTP": b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
                "SSH": b"SSH-2.0-MajidScan\r\n",
                "FTP": b" MajidScan\r\n",
                "SMTP": b"EHLO MajidScan\r\n"
            }
            
            banner = b""
            service_name = self.get_service_name(port)
            
            for service, probe in probes.items():
                if service_name.upper() == service:
                    try:
                        sock.send(probe)
                        banner = sock.recv(1024)
                        break
                    except:
                        pass
            
            sock.close()
            return banner.decode('utf-8', errors='ignore').strip() if banner else ""
        except:
            return ""
    
    def detect_os(self, ip):
        """Basic OS detection using TTL values"""
        try:
            result = subprocess.run(
                ['ping', '-c', '1', '-W', '1', ip],
                capture_output=True,
                text=True,
                timeout=2
            )
            
            if result.returncode == 0:
                # Parse TTL from ping output
                for line in result.stdout.split('\n'):
                    if 'ttl=' in line.lower():
                        ttl = int(''.join(filter(str.isdigit, line.lower().split('ttl=')[1].split()[0])))
                        
                        if ttl <= 64:
                            return "Linux/Unix"
                        elif ttl <= 128:
                            return "Windows"
                        elif ttl <= 255:
                            return "Network Device/Cisco"
                        else:
                            return "Unknown"
            return "OS Detection Failed"
        except Exception as e:
            return f"Error: {str(e)}"
    
    def scan_port(self, ip, port, results_list):
        """Scan a single port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((ip, port))
            
            if result == 0:
                service = self.get_service_name(port)
                service_version = ""
                
                if self.service_detection:
                    service_version = self.detect_service_version(ip, port)
                
                port_info = {
                    "port": port,
                    "state": "open",
                    "service": service,
                    "version": service_version
                }
                results_list.append(port_info)
                
                if self.verbose:
                    print(f"{Colors.OKGREEN}[+] Port {port}/tcp - {service} - OPEN{Colors.ENDC}")
            
            sock.close()
        except Exception as e:
            pass
    
    def discover_hosts(self, network):
        """Discover active hosts on network"""
        active_hosts = []
        ip_range = network.split('/')[0].rsplit('.', 1)[0]
        
        def ping_host(host):
            try:
                result = subprocess.run(
                    ['ping', '-c', '1', '-W', '1', host],
                    capture_output=True,
                    text=True,
                    timeout=2
                )
                if result.returncode == 0:
                    active_hosts.append(host)
                    print(f"{Colors.OKGREEN}[+] Host {host} is alive{Colors.ENDC}")
            except:
                pass
        
        threads = []
        for i in range(1, 255):
            host = f"{ip_range}.{i}"
            t = threading.Thread(target=ping_host, args=(host,))
            t.start()
            threads.append(t)
        
        for t in threads:
            t.join()
        
        return active_hosts
    
    def scan(self):
        """Main scanning function"""
        start_time = datetime.now()
        
        # Resolve target if hostname provided
        if not self.target.replace('.', '').replace('-', '').isdigit():
            resolved_ip = self.resolve_hostname(self.target)
            if resolved_ip:
                self.target = resolved_ip
                print(f"{Colors.OKBLUE}[*] Resolved {self.target} to {resolved_ip}{Colors.ENDC}")
            else:
                print(f"{Colors.FAIL}[!] Could not resolve hostname{Colors.ENDC}")
                return
        
        # Host discovery
        if self.host_discovery:
            print(f"{Colors.HEADER}[*] Starting host discovery on {self.target}{Colors.ENDC}")
            active_hosts = self.discover_hosts(self.target)
            self.results["host_discovery"] = active_hosts
        
        # Port scanning
        if self.ports:
            print(f"{Colors.HEADER}[*] Scanning ports on {self.target}{Colors.ENDC}")
            print(f"{Colors.OKBLUE}[*] Total ports to scan: {len(self.ports)}{Colors.ENDC}")
            
            results_list = []
            threads = []
            
            for port in self.ports:
                t = threading.Thread(
                    target=self.scan_port,
                    args=(self.target, port, results_list)
                )
                t.start()
                threads.append(t)
                
                # Limit threads
                if len(threads) >= self.threads:
                    for t in threads:
                        t.join()
                    threads = []
            
            # Wait for remaining threads
            for t in threads:
                t.join()
            
            # Sort results by port number
            results_list.sort(key=lambda x: x['port'])
            self.results["ports"] = results_list
            
            # OS Detection
            if self.os_detection:
                print(f"{Colors.HEADER}[*] Attempting OS detection{Colors.ENDC}")
                os_info = self.detect_os(self.target)
                self.results["os_info"] = {"detected_os": os_info}
                print(f"{Colors.OKBLUE}[*] Detected OS: {os_info}{Colors.ENDC}")
            
            # Print summary
            self.print_results()
        
        end_time = datetime.now()
        self.results["scan_time"] = str(end_time - start_time)
        
        # Save results
        if self.output_file:
            self.save_results()
    
    def print_results(self):
        """Print scan results"""
        print(f"\n{Colors.HEADER}=== Scan Results for {self.target} ==={Colors.ENDC}")
        
        if self.results["ports"]:
            print(f"\n{Colors.OKBLUE}Open Ports:{Colors.ENDC}")
            print(f"{'Port':<10} {'State':<10} {'Service':<20} {'Version'}")
            print("-" * 80)
            
            for port_info in self.results["ports"]:
                version = port_info.get('version', '')
                if version and len(version) > 40:
                    version = version[:40] + "..."
                
                print(f"{port_info['port']:<10} {Colors.OKGREEN}open{Colors.ENDC:<10} "
                      f"{port_info['service']:<20} {version}")
        
        if self.results.get("os_info"):
            print(f"\n{Colors.OKBLUE}OS Information:{Colors.ENDC}")
            print(f"Detected OS: {self.results['os_info'].get('detected_os', 'Unknown')}")
        
        if self.results.get("host_discovery"):
            print(f"\n{Colors.OKBLUE}Active Hosts:{Colors.ENDC}")
            for host in self.results["host_discovery"]:
                print(f"  - {host}")
        
        print(f"\n{Colors.OKBLUE}Scan completed in {self.results['scan_time']}{Colors.ENDC}")
    
    def save_results(self):
        """Save results to file"""
        try:
            if self.output_file.endswith('.json'):
                with open(self.output_file, 'w') as f:
                    json.dump(self.results, f, indent=4)
            else:
                # Text format
                with open(self.output_file, 'w') as f:
                    f.write(f"MajidScan Report\n")
                    f.write(f"Target: {self.target}\n")
                    f.write(f"Scan Time: {self.results['scan_time']}\n\n")
                    
                    if self.results["ports"]:
                        f.write("Open Ports:\n")
                        for port_info in self.results["ports"]:
                            f.write(f"Port {port_info['port']}: {port_info['service']} (State: open)\n")
            
            print(f"{Colors.OKGREEN}[+] Results saved to {self.output_file}{Colors.ENDC}")
        except Exception as e:
            print(f"{Colors.FAIL}[!] Error saving results: {e}{Colors.ENDC}")

def parse_ports(port_string):
    """Parse port string into list of integers"""
    ports = []
    
    # Handle comma-separated ports and ranges
    parts = port_string.split(',')
    for part in parts:
        if '-' in part:
            try:
                start, end = map(int, part.split('-'))
                ports.extend(range(start, end + 1))
            except:
                pass
        else:
            try:
                ports.append(int(part))
            except:
                pass
    
    return [p for p in ports if 1 <= p <= 65535]

def main():
    parser = argparse.ArgumentParser(
        description="MajidScan - Advanced Network Scanner for Termux",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python majidscan.py -t 192.168.1.1 -p 1-1000
  python majidscan.py -t target.com -sV -A
  python majidscan.py -t 192.168.1.0/24 --discover
  python majidscan.py -t target.com -o results.json
        """
    )
    
    parser.add_argument('-t', '--target', help='Target IP or hostname', required=True)
    parser.add_argument('-p', '--ports', help='Port range (e.g., 1-1000, 80,443)', default='1-1024')
    parser.add_argument('-o', '--output', help='Output file name')
    parser.add_argument('--discover', help='Enable host discovery', action='store_true')
    parser.add_argument('-sV', '--service', help='Enable service version detection', action='store_true')
    parser.add_argument('-O', '--os-detect', help='Enable OS detection', action='store_true')
    parser.add_argument('-A', help='Enable all advanced features', action='store_true')
    parser.add_argument('-T', '--threads', type=int, help='Number of threads (default: 50)', default=50)
    parser.add_argument('--timeout', type=float, help='Connection timeout (default: 1)', default=1)
    parser.add_argument('-v', '--verbose', help='Verbose output', action='store_true')
    parser.add_argument('--version', action='version', version='%(prog)s 1.0.0')
    
    args = parser.parse_args()
    
    scanner = MajidScan()
    scanner.print_banner()
    
    # Set parameters from arguments
    scanner.target = args.target
    scanner.ports = parse_ports(args.ports)
    scanner.verbose = args.verbose
    scanner.service_detection = args.service
    scanner.os_detection = args.os_detect
    scanner.host_discovery = args.discover
    scanner.output_file = args.output
    scanner.threads = args.threads
    scanner.timeout = args.timeout
    
    # Enable all features if -A is used
    if args.A:
        scanner.service_detection = True
        scanner.os_detection = True
        scanner.host_discovery = True
    
    # Validate ports
    if not scanner.ports:
        print(f"{Colors.FAIL}[!] No valid ports specified{Colors.ENDC}")
        sys.exit(1)
    
    # Start scan
    try:
        scanner.scan()
    except KeyboardInterrupt:
        print(f"\n{Colors.WARNING}[!] Scan interrupted by user{Colors.ENDC}")
        sys.exit(0)
    except Exception as e:
        print(f"{Colors.FAIL}[!] Error: {e}{Colors.ENDC}")
        sys.exit(1)

if __name__ == "__main__":
    main()
