from scapy.all import *#sniff, rdpcap, conf, wrpcap, IP, Packet, PacketList, get_if_addr, get_if_addr6, TCP, UDP, ICMP, ARP
from scapy.layers.l2 import Ether
from scapy.interfaces import show_interfaces, get_if_list, ifaces
from scapy.error import Scapy_Exception
from pathlib import Path
from datetime import datetime
import subprocess # for check

def get_host_addrs():
    if_addresses = []
    for iface in conf.ifaces.values():
        addr = get_if_addr(iface.name)
        addr6 = get_if_addr6(iface.name)
        #hwaddr = get_if_hwaddr(iface.name)

        if addr not in if_addresses:
            if_addresses.append(addr)
        if addr6 not in if_addresses and addr6 is not None:
            if_addresses.append(addr6)
        #if hwaddr not in if_addresses:
        #    if_addresses.append(hwaddr)

    return if_addresses

HOST_ADDRESSES = get_host_addrs()

FLAGGED_PACKETS = PacketList()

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
            input_file = "captures/" + input("Please enter the capture file you would like to read from: captures/")

            if not Path(input_file).is_file():
                raise FileExistsError 

            try: 
                capture = rdpcap(input_file)
            except:
                print("Error reading capture.\n")
            finally:
                file_not_found = False  

            valid_bool_input_recieved = False
            same_host = True

            while not valid_bool_input_recieved:
                try:
                    user_input = input("Does the host from the capture file " + input_file + ' have the same host addresses as this host? (Enter "yes" or "no"): ')

                    assert user_input == "yes" or user_input == "no"

                    if user_input == "yes":
                        same_host = True
                        valid_bool_input_recieved = True

                    if user_input == "no":
                        same_host = False
                        valid_bool_input_recieved = True
                except Exception as e:
                    print(e.args[0], 'Please input "yes" or "no"')

            if not same_host:
                HOST_ADDRESSES = []
                print("Please enter the host addresses, and enter -1 when you are done:")
                user_input = ''
                
                while str(user_input) != '-1':
                    user_input = input("Enter an address (or -1 to stop): ")

                    if str(user_input) !=  '-1':
                        print('hi')
                        HOST_ADDRESSES.append(user_input)
                        print(HOST_ADDRESSES)
        except Scapy_Exception as e:
            print(e.args[0])

            if e.args[0] == "No data could be read!":
                file_not_found = False
        except FileExistsError:
            print("File does not exist.")
        except Exception as e:
            print(e.args[0])  

    return capture

def generate_report(capture):

    incoming_packets = get_incoming_packets(capture)
    #incoming_ip_sources = get_all_sources(incoming_packets)

    outgoing_packets = get_outgoing_packets(capture)
    #outgoing_ip_destinations = get_all_sources(outgoing_packets)

    detect_recon(capture)

    detect_access(capture)

    detect_dos(capture)

    graph_traffic(capture)

    output_dir = Path("reports/")
    current_time = (datetime.now()).strftime("%Y%m%d%H%M%S")
    output_file = "report-" + current_time + ".txt" 
    file_path = output_dir / output_file

    with open(file_path, "w") as f:
        barrier = '-' * 128 + '\n'
        f.write(barrier)

        for entry in FLAGGED_PACKETS:
            f.write("PACKET SUMMARY: " + entry[0].summary() + "\n")
            f.write("FLAG REASON: " + entry[1] + "\n")
            f.write(barrier)

    print("report made in", output_file)

def get_incoming_packets(capture):
    for packet in capture:
        if packet_is_incoming(packet):
            yield packet

def packet_is_incoming(packet):
    if IP in packet:
        if packet[IP].dst in HOST_ADDRESSES:
            return True

def get_outgoing_packets(capture):
    for packet in capture:
        if packet_is_outgoing(packet):
            yield packet

def packet_is_outgoing(packet):
    if IP in packet:
        if packet[IP].src in HOST_ADDRESSES:
            return True

def get_all_sources(packet_list):
    all_sources = []

    for packet in packet_list:
        if IP in packet:
            source = packet[IP].src 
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

    return all_destinations

def flag_packet(packet, reason):
    FLAGGED_PACKETS.append((packet, reason))
  
def detect_recon(capture):
    solicited_addrs = []

    source_to_probes = defaultdict(list)

    WELL_KNOWN_PORTS = set(range(0, 1024))  

    print(HOST_ADDRESSES)    
    for packet in capture:

        # Irregulat ICMP ping detection
        if IP in packet:
            if packet[IP].src in HOST_ADDRESSES:
                solicited_addrs.append(packet[IP].dst)
            elif packet[IP].src not in solicited_addrs and packet[IP].dst in HOST_ADDRESSES and ICMP in packet:
                flag_packet(packet, "Possible reconnaissance attack: irregular ICMP ping")

        # Port scan detection
        if TCP in packet:
            tcp_layer = packet.getlayer(TCP)
            if packet[IP].src not in HOST_ADDRESSES and tcp_layer.flags & 0x02 == 0x02 and packet[TCP].dport in WELL_KNOWN_PORTS:
                source_to_probes[packet[IP].src].append((packet.time, packet[TCP].dport, packet))

    # Validate port scan based on frenquency, in order to not incorrectly flag regular traffic
    for source_ip, probes in source_to_probes.items():
        unique_ports = set()
        times = []

        for probe in probes:
            times.append(probe[0])
            unique_ports.add(probe[1])

        timespan = 1
        if len(probes) == 1:
            timespan = capture[0].time / capture[len(capture) - 1].time
        else:
            timespan = max(times) - min(times) # seconds

        unique_probes_per_minute = len(unique_ports) / timespan * 60

        if unique_probes_per_minute > 1 and len(probes) > 5:
            for probe in probes:
                flag_packet(probe[2], "Possible reconnaissance attack: potential port scan")
        
def detect_access(incoming_packets):
    possible_ssh_queries = PacketList()
    possible_telnet_queries = PacketList()
    
    for packet in incoming_packets:
        if TCP not in packet:
            continue

        if packet[TCP].dport == 22:
            flag_packet(packet, "detect_access: possible ssh attempt")
            possible_ssh_queries.append(packet)

        if packet[TCP].dport == 23:
            flag_packet(packet, "detect_access: possible Telnet attempt")
            possible_telnet_queries.append(packet)
    
def detect_dos(incoming_packets):
    UDP_packets = []
    #for packet in incoming_packets:
    #    if UDP

def graph_traffic(capture):
    print()

capture = None

while capture is None:
    capture = load_capture()

print("Capture successfully loaded.")

generate_report(capture)