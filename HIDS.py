from scapy.all import  sniff, rdpcap, conf, wrpcap, IP, IPv6, PacketList, get_if_addr, get_if_addr6, get_if_hwaddr, TCP, ETHER, UDP, ICMP, ARP
from scapy.interfaces import show_interfaces, get_if_list, ifaces
from scapy.error import Scapy_Exception
from pathlib import Path
from datetime import datetime
import subprocess # for check

def load_capture():
    cap_choice = None

    print("Select a capture method:")
    print("  1. Live Capture")
    print("  2. File Caputre")

    while not (cap_choice == 1 or cap_choice == 2):
        print("Please select an option: ", end='')
        
        try:
            cap_choice = int(input())
        except:
            print("Invalid input.")
    
    if cap_choice == 1:
        return live_capture()
    elif cap_choice == 2:
        return file_capture()
        
def live_capture():
    if_choice = -1
    interfaces = [iface.name for iface in conf.ifaces.values()]

    interfaces.append("all")

    if_len = len(interfaces)

    print("\nPlease select one of the following interfaces to capture")

    for i in range(if_len):
        print(' ', i + 1, '. ', interfaces[i], sep='')
    
    while if_choice not in range(1, if_len + 1):
        try:
            if_choice = int(input("Please enter the interface you would like to capture: "))

            if if_choice < 0 or if_choice > if_len:
                raise ValueError
        except:
            print("Invalid interface.")

    duration = 60

    try:
        duration = int(input("Enter desired capture duration in seconds: "))
    except:
        print("Error capturing duration, defaulted to 60 seconds.")
    
    if if_choice == len(interfaces):  
        print("Capturing all interfaces...")
        capture = sniff(timeout=duration)
    else:
        print("\nCapturing interface", interfaces[if_choice - 1]+'...')
        capture = sniff(iface=interfaces[if_choice - 1], timeout=duration)

    try:
        output_dir = Path("captures/")

        current_time = (datetime.now()).strftime("%Y%m%d%H%M%S")
        output_file = "capture-" + current_time + ".pcapng" 

        file_path = output_dir / output_file

        wrpcap(str(file_path), capture)

        print("Capture written to", str(file_path))
    except Exception as e:
        print("Error writing capture to output.pcapng:", e)

    return capture

def file_capture():                    
    capture = None
    file_not_found = True

    print()
    
    while file_not_found:
        try:
            input_file = input("Please enter the capture file you would like to read from: ")

            if not Path(input_file).is_file():
                raise FileExistsError 

            try: 
                capture = rdpcap(input_file)
            except:
                print("Error reading capture.\n")
            finally:
                file_not_found = False
        except Scapy_Exception as e:
            print(e.args[0])

            if e.args[0] == "No data could be read!":
                file_not_found = False
        except FileExistsError:
            print("File does not exist.")
        except:
            print("Invalid file.")  

    return capture

def generate_report(capture):
    host_addrs = get_host_addrs();

    print("Host ips:")

    for ip in host_addrs:
        print(ip)

    incoming_packets = get_incoming_packets(capture, host_addrs)
    incoming_ip_sources = get_all_sources(incoming_packets)

    outgoing_packets = get_outgoing_packets(capture, host_addrs)
    outgoing_ip_destinations = get_all_sources(outgoing_packets)

    print("\nAll incoming packet sources:")
    for ip in incoming_ip_sources:
        print(ip)

    print("\nAll outgoing packet destinations:")
    for ip in outgoing_ip_destinations:
        print(ip)

    print()

    capture_sessions = capture.sessions()
    for thing in capture_sessions:
        print(thing)

    recon_status = detect_recon(capture)

    access_status = detect_access(capture)

    dos_status = detect_dos(capture)

    malware_status = detect_malware(capture)

    traffic_status = detect_spikes(capture)
    
    print("--------------------------------------------------------")
    print("    INSTRUSION DETECTION AND TRAFFIC ANALYSIS REPORT    ")
    print("--------------------------------------------------------")

    print("Reconnaissance Attack Status:")
    print(recon_status)

    print("Access Attack Status:")
    print(access_status)
    
    print("Denial of Service (DoS) Attack Status:")
    print(dos_status)

    print("Malware Status:")
    print(malware_status)

    print("Traffic Analysis:")
    print(traffic_status)

def get_host_addrs():
    if_addresses = []
    for iface in conf.ifaces.values():
        addr = get_if_addr(iface.name)
        addr6 = get_if_addr6(iface.name)
        hwaddr = get_if_hwaddr(iface.name)

        if addr not in if_addresses:
            if_addresses.append(addr)
        if addr6 not in if_addresses and addr6 is not None:
            if_addresses.append(addr6)
        if hwaddr not in if_addresses:
            if_addresses.append(hwaddr)

    return if_addresses

def get_incoming_packets(capture, host_addresses):
    for packet in capture:
        if IP  in packet:
            if packet[IP].dst in host_addresses:
                yield packet
        if IPv6 in packet:
            if packet[IPv6].dst in host_addresses:
                yield packet

def get_outgoing_packets(capture, host_addresses):
    for packet in capture:
        if IP in packet:
            if packet[IP].src in host_addresses:
                yield packet

        if IPv6 in packet:
            if packet[IPv6].src in host_addresses:
                yield packet

def packet_is_outgoing(packet, host_addresses):
    if IP in packet:
        if packet[IP].src in host_addresses:
            return True
    
    if IPv6 in packet:
        if packet[IPv6].src in host_addresses:
            return True

    if ETHER in packet:
        if packet[ETHER].hwscr in host_addresses:
            return True

def get_all_sources(packet_list):
    all_sources = []

    for packet in packet_list:
        if IP in packet:
            source = packet[IP].src
            if source not in all_sources:
                all_sources.append(source)

        if IPv6 in packet:
            source = packet[IPv6].src
            if source not in all_sources:
                all_sources.append(source)            

    return all_sources

def get_all_destinations(packet_list):
    all_destinations = []

    for packet in packet_list:
        if IP in packet:
            destinations = packet[IP].src
            if destinations not in all_destinations:
                all_destinations.append(destinations)

        if IPv6 in packet:
            destinations = packet[IPv6].src
            if destinations not in all_destinations:
                all_destinations.append(destinations)            

    return all_destinations
       
def detect_recon(capture):
    solicited_addrs = []
    unsolicited_addrs = []
    
    for packet in capture:
        "hi"
        

def detect_access(incoming_packets):
    possible_ssh_queries = PacketList()
    possible_telnet_queries = PacketList()
    
    for packet in incoming_packets:
        if TCP not in packet:
            continue

        if packet[TCP].dport == 22:
            possible_ssh_queries.append(packet)

        if packet[TCP].dport == 23:
            possible_telnet_queries.append(packet) 

    print("Possible SSH queries:")
    for packet in possible_ssh_queries:
        print(packet.summary())

    print("Possible TELNET queries:")
    for packet in possible_telnet_queries:
        print(packet.summary())
    

def detect_dos(capture):
    print()

def detect_malware(capture):
    print()

def detect_spikes(capture):
    print()

capture = None

while capture is None:
    capture = load_capture()

print("Capture successfully loaded.")

generate_report(capture)