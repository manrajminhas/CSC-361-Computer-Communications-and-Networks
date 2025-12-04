import struct
import sys
import socket
import math

class IPHeader:
    def __init__(self, data):
        # Unpack the first 20 bytes of the IP header
        # ! = Network Endian, B=uchar, H=ushort
        iph = struct.unpack('!BBHHHBBH4s4s', data[:20])
        
        self.version_ihl = iph[0]
        self.version = self.version_ihl >> 4
        self.ihl = self.version_ihl & 0xF
        self.ihl_bytes = self.ihl * 4  # Header length in bytes
        
        self.tos = iph[1]
        self.total_len = iph[2]
        self.identification = iph[3]
        
        self.flags_offset = iph[4]
        self.flags = (self.flags_offset >> 13) & 0x7
        # Check MF bit mask (0x2000 in big endian short view usually corresponds to bit 2)
        self.mf_flag = (self.flags_offset & 0x2000) != 0 
        self.fragment_offset = (self.flags_offset & 0x1FFF) * 8 # Offset in bytes
        
        self.ttl = iph[5]
        self.protocol = iph[6]
        self.checksum = iph[7]
        self.src_address = socket.inet_ntoa(iph[8])
        self.dst_address = socket.inet_ntoa(iph[9])

class UDPHeader:
    def __init__(self, data):
        # !HHHH = Src Port, Dst Port, Len, Checksum
        udph = struct.unpack('!HHHH', data[:8])
        self.src_port = udph[0]
        self.dst_port = udph[1]
        self.length = udph[2]
        self.checksum = udph[3]

class ICMPHeader:
    def __init__(self, data):
        # !BBHHH = Type, Code, Checksum, ID, Seq
        icmph = struct.unpack('!BBHHH', data[:8])
        self.type = icmph[0]
        self.code = icmph[1]
        self.checksum = icmph[2]
        self.id = icmph[3]
        self.seq = icmph[4]

def analyze_trace(filename):
    print(f"--- Analyzing: {filename} ---")
    
    # --- DATA STRUCTURES ---
    # Stores sent probes. Key = Identifier (Port or Seq), Value = Timestamp
    probes = {} 
    
    # R1 Variables
    source_node = None
    ultimate_dest_node = None
    
    # Key: Router IP, Value: Hop Count (TTL from inner packet) for correct sorting
    intermediate_nodes = {} 
    protocols_found = set()
    
    # Fragmentation: Key: IP_ID, Value: {count, last_offset}
    fragment_groups = {} 
    
    # RTT Data: Key: IP, Value: [list of rtts in ms]
    rtt_data = {}

    # R2 Variables
    ttl_counts = {} # Key: TTL, Value: Count of probes sent

    try:
        with open(filename, 'rb') as f:
            # Pcap Global Header (24 bytes)
            global_header = f.read(24)
            if len(global_header) < 24: return
            
            # Determine Endianness from Magic Number
            magic = global_header[:4]
            if magic == b'\xa1\xb2\xc3\xd4':
                endian = '>' # Big Endian
            elif magic == b'\xd4\xc3\xb2\xa1':
                endian = '<' # Little Endian
            else:
                endian = '<' # Default

            while True:
                # Pcap Packet Header (16 bytes)
                pkt_header = f.read(16)
                if not pkt_header: break
                
                ph = struct.unpack(endian + 'IIII', pkt_header)
                ts_sec = ph[0]
                ts_usec = ph[1]
                incl_len = ph[2]
                
                timestamp = ts_sec + (ts_usec / 1000000.0)
                pkt_data = f.read(incl_len)
                
                # Parse Ethernet (Skip 14 bytes)
                eth_len = 14
                if len(pkt_data) < eth_len: continue
                ip_data = pkt_data[eth_len:]
                
                # Parse IP
                try:
                    ip = IPHeader(ip_data)
                except:
                    continue # Skip malformed or non-IP
                
                # R1: Collect Protocols
                if ip.protocol == 1: protocols_found.add("1: ICMP")
                elif ip.protocol == 17: protocols_found.add("17: UDP")

                # R1: Collect Fragmentation Info
                if ip.mf_flag or ip.fragment_offset > 0:
                    if ip.identification not in fragment_groups:
                        fragment_groups[ip.identification] = {'count': 0, 'last_offset': 0}
                    
                    fragment_groups[ip.identification]['count'] += 1
                    if ip.fragment_offset > fragment_groups[ip.identification]['last_offset']:
                        fragment_groups[ip.identification]['last_offset'] = ip.fragment_offset

                # --- TRANSPORT LAYER ---
                trans_data = ip_data[ip.ihl_bytes:]
                
                # === 1. OUTGOING PROBES (Source -> Router/Dest) ===
                is_probe = False
                probe_key = None

                # Case A: UDP Probe (Linux)
                if ip.protocol == 17:
                    udp = UDPHeader(trans_data)
                    # Filter check for Linux Traceroute ports
                    if 33434 <= udp.dst_port <= 33529:
                        is_probe = True
                        probe_key = udp.src_port # Linux matches on Source Port
                
                # Case B: ICMP Echo Probe (Windows)
                elif ip.protocol == 1:
                    icmp = ICMPHeader(trans_data)
                    if icmp.type == 8: # Echo Request
                        is_probe = True
                        probe_key = icmp.seq # Windows matches on Seq Num
                
                if is_probe:
                    # R1: Identify Nodes
                    if source_node is None: source_node = ip.src_address
                    if ultimate_dest_node is None: ultimate_dest_node = ip.dst_address
                    
                    # Store Probe (Only if it's the first fragment)
                    if ip.fragment_offset == 0:
                        probes[probe_key] = timestamp
                        
                        # R2: Count Probes per TTL
                        if ip.ttl not in ttl_counts: ttl_counts[ip.ttl] = 0
                        ttl_counts[ip.ttl] += 1

                # === 2. INCOMING RESPONSES (Router/Dest -> Source) ===
                else:
                    if ip.protocol == 1:
                        icmp = ICMPHeader(trans_data)
                        match_key = None
                        
                        # Case C: Time Exceeded (from Router)
                        if icmp.type == 11: 
                            # Extract Original Datagram (Payload starts 8 bytes after ICMP header)
                            inner_payload = trans_data[8:]
                            if len(inner_payload) >= 20:
                                inner_ip = IPHeader(inner_payload)
                                inner_trans = inner_payload[inner_ip.ihl_bytes:]
                                
                                # KEY FIX: Get TTL from Inner Packet to determine Hop Count
                                hop_count = inner_ip.ttl

                                # Find key inside the inner payload
                                if inner_ip.protocol == 17: # Original was UDP
                                    inner_udp = UDPHeader(inner_trans)
                                    match_key = inner_udp.src_port
                                elif inner_ip.protocol == 1: # Original was ICMP
                                    inner_icmp = ICMPHeader(inner_trans)
                                    match_key = inner_icmp.seq
                                    
                                # Record Intermediate Node using TTL as sorting key
                                if match_key in probes:
                                    if ip.src_address not in intermediate_nodes:
                                        intermediate_nodes[ip.src_address] = hop_count

                        # Case D: Echo Reply (from Ultimate Dest)
                        elif icmp.type == 0:
                            match_key = icmp.seq
                        
                        # Calculate RTT if matched
                        if match_key is not None and match_key in probes:
                            rtt = (timestamp - probes[match_key]) * 1000 # to ms
                            if ip.src_address not in rtt_data:
                                rtt_data[ip.src_address] = []
                            rtt_data[ip.src_address].append(rtt)

    except FileNotFoundError:
        print(f"Error: File {filename} not found.")
        return
    except Exception as e:
        print(f"Error reading {filename}: {e}")
        return

    # --- OUTPUT GENERATION (R1) ---
    print(f"The IP address of the source node: {source_node}")
    print(f"The IP address of ultimate destination node: {ultimate_dest_node}")
    
    print("The IP addresses of the intermediate destination nodes:")
    # Sort by HOP COUNT (TTL) logic
    sorted_routers = sorted(intermediate_nodes.keys(), key=lambda k: intermediate_nodes[k])
    
    for i, router in enumerate(sorted_routers):
        print(f"router {i+1}: {router},")
        
    print("\nThe values in the protocol field of IP headers:")
    for p in sorted(protocols_found):
        print(p)
        
    # Fragmentation Output
    f_count = 0
    f_offset = 0
    for fid in fragment_groups:
        if fragment_groups[fid]['count'] > 1:
            f_count = fragment_groups[fid]['count']
            f_offset = fragment_groups[fid]['last_offset']
            break 
            
    print(f"\nThe number of fragments created from the original datagram is: {f_count}")
    print(f"The offset of the last fragment is: {f_offset}")
    
    print("\n--- RTT Statistics ---")
    all_hops = sorted_routers + [ultimate_dest_node] if ultimate_dest_node else sorted_routers
    for ip in all_hops:
        if ip in rtt_data:
            rtts = rtt_data[ip]
            avg = sum(rtts) / len(rtts)
            if len(rtts) > 1:
                variance = sum((x - avg) ** 2 for x in rtts) / (len(rtts))
                sd = math.sqrt(variance)
            else:
                sd = 0.0
            print(f"The avg RTT between {source_node} and {ip} is: {avg:.2f} ms, the s.d. is: {sd:.2f} ms")

    # --- R2 DATA SUMMARY ---
    print("\n[R2 Data Helper]")
    print("Probes per TTL (Check if consistent):")
    for ttl in sorted(ttl_counts.keys()):
        print(f"TTL {ttl}: {ttl_counts[ttl]} probes")
        
    print("Router Sequence (For comparison):")
    print(" -> ".join(sorted_routers))
    print("\n" + "="*40 + "\n")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python ip_analyzer.py <file1> <file2> ...")
    else:
        for fname in sys.argv[1:]:
            analyze_trace(fname)