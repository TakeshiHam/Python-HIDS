from scapy.all import *#sniff, rdpcap, conf, wrpcap, IP, Packet, PacketList, get_if_addr, get_if_addr6, TCP, UDP, ICMP, ARP
from scapy.layers.l2 import Ether
from scapy.interfaces import show_interfaces, get_if_list, ifaces
from scapy.error import Scapy_Exception
from pathlib import Path
from datetime import datetime
import matplotlib.pyplot as plt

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

TIME = (datetime.now()).strftime("%Y%m%d%H%M%S")

# Loads capture to be analyzed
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

# Sniffs packets live from the host running the program, user can specify interfaces and duration for sniff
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
        print("\nCapturing all interfaces...")
        capture = sniff(timeout=duration)
    else:
        print("\nCapturing interface", interfaces[if_choice - 1]+'...')
        capture = sniff(iface=interfaces[if_choice - 1], timeout=duration)

    try:
        output_dir = Path("captures/")
        output_file = "capture-" + TIME + ".pcapng" 
        file_path = output_dir / output_file

        wrpcap(str(file_path), capture)

        print("Capture written to", str(file_path))
    except Exception as e:
        print("Error writing capture to output.pcapng:", e)

    return capture

# Captures packets from a pre-existing file such as a .pcapng file.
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

# Generates a report from a packet capture, a txt report and two graphical reports are saved to the report directory
def generate_report(capture):

    incoming_packets = get_incoming_packets(capture)

    outgoing_packets = get_outgoing_packets(capture)

    detect_recon(capture)

    detect_access(capture, incoming_packets)

    capture_timespan = 1

    if len(capture) == 1:
        capture_timespan = 1
    else:
        capture_timespan = float(capture[len(capture) - 1].time - capture[0].time)

    if capture_timespan == 0:
        capture_timespan = 1

    detect_dos(incoming_packets, capture_timespan)

    graph_traffic(incoming_packets, outgoing_packets, capture_timespan)

    output_dir = Path("reports/")
    output_file = "report-" + TIME + ".txt" 
    file_path = output_dir / output_file

    with open(file_path, "w") as f:
        barrier = '-' * 128 + '\n'
        f.write(barrier)

        for entry in FLAGGED_PACKETS:
            f.write("PACKET SUMMARY: " + entry[0].summary() + "\n")
            f.write("FLAG REASON: " + entry[1] + "\n")
            f.write(barrier)

    print("\nReport saved to", output_file + '.')

# Gets a list of all incoming packets from a capture 
def get_incoming_packets(capture):
    incoming_packets = PacketList()

    for packet in capture:
        if packet_is_incoming(packet):
            incoming_packets.append(packet)

    return incoming_packets

# Returns true if a given packet is incoming
def packet_is_incoming(packet):
    if IP in packet:
        if packet[IP].dst in HOST_ADDRESSES:
            return True

# Gets a list of all outgoing packets
def get_outgoing_packets(capture):
    outgoing_packets = PacketList()

    for packet in capture:
        if packet_is_outgoing(packet):
            outgoing_packets.append(packet)
    
    return outgoing_packets

# Returns true if a given packet is outgoing
def packet_is_outgoing(packet):
    if IP in packet:
        if packet[IP].src in HOST_ADDRESSES:
            return True

# Flags a packet to be logged in final report
def flag_packet(packet, reason):
    FLAGGED_PACKETS.append((packet, reason))

# detects reconnaissance attacks in a given capture
def detect_recon(capture):
    solicited_addrs = []

    source_to_probes = defaultdict(list)

    WELL_KNOWN_PORTS = [1, 2, 3, 4, 5, 6, 7, 25, 49, 69, 110, 111, 135, 137-139, 143, 389, 445, 514, 1433, 1521, 3306, 3389, 5432, 5900]

    for packet in capture:

        # Irregulat ICMP ping detection
        if IP in packet:
            if packet_is_outgoing(packet):
                solicited_addrs.append(packet[IP].dst)
            elif packet[IP].src not in solicited_addrs and packet[IP].dst in HOST_ADDRESSES and ICMP in packet:
                flag_packet(packet, "Possible reconnaissance attack: unsolicited ICMP ping")

        # Port scan detection
        if TCP in packet:
            tcp_layer = packet.getlayer(TCP)
            if packet[IP].src not in HOST_ADDRESSES and tcp_layer.flags & 0x02 == 0x02 and packet[TCP].dport in WELL_KNOWN_PORTS:
                source_to_probes[packet[IP].src].append((float(packet.time), packet[TCP].dport, packet))

    # Validate port scan based on frenquency, in order to not incorrectly flag regular traffic
    for source_ip, probes in source_to_probes.items():
        unique_ports = set()
        times = []

        for probe in probes:
            times.append(probe[0])
            unique_ports.add(probe[1])

        timespan = 1
        if len(probes) == 1:
            if len(capture) == 1:
                capture_timespan = capture[0].time
            else:
                timespan = capture[len(capture) - 1].time - capture[0].time
        else:
            timespan = max(times) - min(times) # seconds

        unique_probes_per_minute = len(unique_ports) / timespan * 60

        if unique_probes_per_minute > 10 and len(unique_ports) > 20:
            for probe in probes:
                flag_packet(probe[2], "Possible reconnaissance attack: potential port scan")

# detects access attacks in a given capture
def detect_access(capture, incoming_packets):
    whitelist = []

    possible_ssh_queries = PacketList()
    possible_telnet_queries = PacketList()

    for packet in capture:
        if IP in packet:
            if packet_is_outgoing(packet):
                whitelist.append(packet[IP].dst)
    
    for packet in incoming_packets:
        if TCP not in packet:
            continue

        if packet[TCP].dport == 22 and packet[IP].src not in whitelist:
            flag_packet(packet, "Possible access attack: possible ssh attempt")
            possible_ssh_queries.append(packet)

        if packet[TCP].dport == 23 and packet[IP].src not in whitelist:
            flag_packet(packet, "Possible access attack: possible Telnet attempt")
            possible_telnet_queries.append(packet)

# detects DoS attacks in a given capture
def detect_dos(incoming_packets, capture_timespan):
    ptime_offset = incoming_packets[0].time
    ICMP_packets = incoming_packets.filter(lambda packet: packet.haslayer(ICMP))
    UDP_packets = incoming_packets.filter(lambda packet: packet.haslayer(UDP) and not packet.haslayer(TCP))
    TCP_packets = incoming_packets.filter(lambda packet: packet.haslayer(TCP))

    ICMP_rate = len(ICMP_packets) / capture_timespan
    UDP_rate = len(UDP_packets) / capture_timespan
    TCP_rate = len(TCP_packets) / capture_timespan
    incoming_packet_rate = float(len(incoming_packets) / capture_timespan)
    
    for i in range(round(capture_timespan)):
        incoming_packets_in_window = incoming_packets.filter(lambda packet: float(packet.time) >= i + ptime_offset and float(packet.time) <= i + 1 + ptime_offset)
        ICMP_packets_in_window = incoming_packets_in_window.filter(lambda packet: packet.haslayer(ICMP))
        UDP_packets_in_window = incoming_packets_in_window.filter(lambda packet: packet.haslayer(UDP) and not packet.haslayer(TCP))
        TCP_packets_in_window = incoming_packets_in_window.filter(lambda packet: packet.haslayer(TCP))

        exact_local_time_span = 1

        if len(incoming_packets_in_window) > 1:
            local_packet_times = [packet.time for packet in incoming_packets_in_window]
            if max(local_packet_times) != min(local_packet_times):
                exact_local_time_span = float(max(local_packet_times) - min(local_packet_times))

        local_ICMP_rate = len(ICMP_packets_in_window) / exact_local_time_span
        local_TCP_rate = len(TCP_packets_in_window) / exact_local_time_span
        local_UDP_rate = len(UDP_packets_in_window) / exact_local_time_span
        local_incoming_packet_rate = len(incoming_packets_in_window) / exact_local_time_span

        if local_incoming_packet_rate == 0:
            local_incoming_packet_rate = incoming_packet_rate

        if local_ICMP_rate / local_incoming_packet_rate > 10 * ICMP_rate / incoming_packet_rate:
            for packet in ICMP_packets_in_window:
                flag_packet(packet, "Possible Denial of Service attack: packet is part of abnormally high ICMP traffic")

        if local_TCP_rate / local_incoming_packet_rate > 10 * TCP_rate / incoming_packet_rate:
                for packet in TCP_packets_in_window:
                    flag_packet(packet, "Possible Denial of Service attack: packet is part of abnormally high TCP traffic")

        if local_UDP_rate / local_incoming_packet_rate > 10 * UDP_rate / incoming_packet_rate:
                for packet in UDP_packets_in_window:
                    flag_packet(packet, "Possible Denial of Service attack: packet is part of abnormally high UDP traffic")

# Graphs incoming and outgoing traffic using matplotlib
def graph_traffic(incoming_packets, outgoing_packets, capture_timespan):
    print("\nGraphing traffic...")
    ptime_offset = incoming_packets[0].time

    x = []

    incoming_y_ICMP = []
    incoming_y_TCP = []
    incoming_y_UDP = []

    outgoing_y_ICMP = []
    outgoing_y_TCP = []
    outgoing_y_UDP = []
    
    for i in range(round(capture_timespan)):
        incoming_packets_in_window = incoming_packets.filter(lambda packet: float(packet.time) >= i + ptime_offset and float(packet.time) <= i + 1 + ptime_offset)
        incoming_ICMP_packets_in_window = incoming_packets_in_window.filter(lambda packet: packet.haslayer(ICMP))
        incoming_TCP_packets_in_window = incoming_packets_in_window.filter(lambda packet: packet.haslayer(TCP))
        incoming_UDP_packets_in_window = incoming_packets_in_window.filter(lambda packet: packet.haslayer(UDP) and not packet.haslayer(TCP))

        outgoing_packets_in_window = outgoing_packets.filter(lambda packet: float(packet.time) >= i + ptime_offset and float(packet.time) <= i + 1 + ptime_offset)
        outgoing_ICMP_packets_in_window = outgoing_packets_in_window.filter(lambda packet: packet.haslayer(ICMP))
        outgoing_TCP_packets_in_window = outgoing_packets_in_window.filter(lambda packet: packet.haslayer(TCP))
        outgoing_UDP_packets_in_window = outgoing_packets_in_window.filter(lambda packet: packet.haslayer(UDP) and not packet.haslayer(TCP))
        
        x.append(i)

        incoming_y_ICMP.append(len(incoming_ICMP_packets_in_window))
        incoming_y_TCP.append(len(incoming_TCP_packets_in_window))
        incoming_y_UDP.append(len(incoming_UDP_packets_in_window))

        outgoing_y_ICMP.append(len(outgoing_ICMP_packets_in_window))
        outgoing_y_TCP.append(len(outgoing_TCP_packets_in_window))
        outgoing_y_UDP.append(len(outgoing_UDP_packets_in_window)) 

    incoming_filename = "reports/outgoing-traffic" + TIME + ".png"
    outgoing_filename = "reports/incoming-traffic" + TIME + ".png"

    fig1, ax1 = plt.subplots()
    ax1.plot(x, incoming_y_ICMP, label="Incoming ICMP")
    ax1.plot(x, incoming_y_TCP, label="Incoming TCP")
    ax1.plot(x, incoming_y_UDP, label="Incoming UDP")
    ax1.legend()
    ax1.set_title("Incoming traffic")
    ax1.set_xlabel("Seconds")
    ax1.set_ylabel("Number of packets")
    fig1.savefig(incoming_filename)

    fig2, ax2 = plt.subplots()
    ax2.plot(x, outgoing_y_ICMP, label="Outgoing ICMP")
    ax2.plot(x, outgoing_y_TCP, label="Outgoing TCP")
    ax2.plot(x, outgoing_y_UDP, label="Outgoing UDP")
    ax2.legend()
    ax1.set_title("Outgoing traffic")
    ax2.set_xlabel("Seconds")
    ax2.set_ylabel("Number of packets")
    fig2.savefig(outgoing_filename)

    print("Traffic graphs saved to", incoming_filename, "and", outgoing_filename + '.')

capture = None

while capture is None:
    capture = load_capture()

if len(capture) == 0:
    print("Provided capture was empty.")
else:
    generate_report(capture)