#!/usr/bin/env python3

"""
CSc 361: Computer Communications and Networks
Assignment 2: TCP Traffic Analysis
Name: Manraj Minhas
V-Number: V00998047

This program analyzes a pcap file to extract TCP connection details
and compute summary statistics, as per the assignment requirements.
It parses pcap, Ethernet, IPv4, and TCP headers from scratch
using only standard Python 3 libraries.

Usage:
    python3 tcp_analyzer.py <trace_file.cap>
"""

import sys
import struct
import collections

# --- Helper Functions ---

def format_ip(ip_raw):
    """Converts a 4-byte raw IP address to a dotted-decimal string."""
    return ".".join(map(str, ip_raw))

def get_stats(data_list):
    """Calculates min, mean, and max for a list of numbers."""
    if not data_list:
        return 0, 0, 0
    
    min_val = min(data_list)
    max_val = max(data_list)
    mean_val = sum(data_list) / len(data_list)
    
    return min_val, mean_val, max_val

# --- Data Structures ---

class TCPConnection:
    """
    A class to store and track the state of a single TCP connection.
    A connection is defined by its 4-tuple, but for simplicity here,
    we store the 'source' as the sender of the *first* packet seen
    for this connection.
    """
    def __init__(self, src_ip, src_port, dest_ip, dest_port, first_packet_time, first_packet_is_syn):
        # Connection identifiers
        self.src_ip = src_ip
        self.src_port = src_port
        self.dest_ip = dest_ip
        self.dest_port = dest_port
        
        # State counters
        self.syn_count = 0
        self.fin_count = 0
        self.rst_count = 0
        
        # Status (S#F# or R)
        self.status = ""
        self.is_complete = False
        
        # Timing
        self.start_time = None  # Timestamp of first SYN
        self.end_time = None    # Timestamp of *last* FIN
        self.first_packet_time = first_packet_time
        self.last_data_time = None # Timestamp of last packet with data
        
        # Pre-established check
        self.first_packet_is_syn = first_packet_is_syn
        
        # Packet and Byte counters
        self.packets_src_to_dest = 0
        self.packets_dest_to_src = 0
        self.data_bytes_src_to_dest = 0
        self.data_bytes_dest_to_src = 0
        
        # Lists for statistical analysis
        self.window_sizes = []
        self.rtt_samples = []
        
        # Packet store for RTT calculation
        # Stores tuples: (timestamp, is_from_src, seq, ack, data_len, is_syn, is_fin, is_ack)
        self.packets = []

    def update_state(self, is_from_src, data_len, is_syn, is_fin, is_rst, relative_time):
        """Updates connection state based on a new packet."""
        
        if is_from_src:
            self.packets_src_to_dest += 1
            self.data_bytes_src_to_dest += data_len
        else:
            self.packets_dest_to_src += 1
            self.data_bytes_dest_to_src += data_len

        if data_len > 0:
            self.last_data_time = relative_time
            
        if is_syn:
            self.syn_count += 1
            if self.start_time is None:
                self.start_time = relative_time
                
        if is_fin:
            self.fin_count += 1
            self.end_time = relative_time  # Always update to capture the *last* FIN
            
        if is_rst:
            self.rst_count += 1

    def calculate_rtt(self):
        """
        Calculates RTT samples for this connection using Method 1 from Q&A.
        Iterates through 'sent' packets (from src, with data/SYN/FIN) and
        finds the first matching 'ack' packet (from dest).
        
        **UPDATED:** Now correctly handles 32-bit sequence number wraparound.
        """
        
        # Separate packets into sent (from src, expecting ACK) and received ACKs (from dest)
        sent_packets = [] # Tuples: (timestamp, expected_ack_num)
        ack_packets = []  # Tuples: (timestamp, ack_num)

        for pkt in self.packets:
            ts, is_from_src, seq, ack, data_len, is_syn, is_fin, is_ack = pkt
            
            if is_from_src:
                # Only packets that consume a sequence number expect an ACK
                if data_len > 0 or is_syn or is_fin:
                    
                    # Calculate how many sequence numbers are consumed
                    consumed_seq = data_len
                    if is_syn: consumed_seq += 1
                    if is_fin: consumed_seq += 1
                    
                    # Calculate the expected ACK num, handling 32-bit wraparound
                    # (seq + consumed_seq) % 2**32
                    expected_ack = (seq + consumed_seq) & 0xFFFFFFFF 
                    
                    sent_packets.append((ts, expected_ack))
            
            elif is_ack: # From destination and is an ACK
                ack_packets.append((ts, ack))
        
        # Keep track of which sent packets have been "acked" to avoid reuse
        acked_sent_indices = set()

        # For each ACK, find the *first* un-acked sent packet it matches
        # This implements Q&A Method 1
        for ack_ts, ack_num in ack_packets:
            for i in range(len(sent_packets)):
                if i in acked_sent_indices:
                    continue
                
                sent_ts, expected_ack = sent_packets[i]
                
                if expected_ack == ack_num:
                    rtt = ack_ts - sent_ts
                    if rtt >= 0: # Ensure no time-travel
                        self.rtt_samples.append(rtt)
                        acked_sent_indices.add(i)
                        break # Move to the next ACK packet

    def finalize_status(self):
        """Sets the final status string (S#F# or R) and completeness."""
        if self.rst_count > 0:
            self.status = "R"
        else:
            self.status = f"S{self.syn_count}F{self.fin_count}"
            
        self.is_complete = (self.syn_count >= 1 and self.fin_count >= 1)


# --- Main Parsing and Analysis Function ---

def parse_pcap_file(filename):
    """
    Main function to read, parse, and analyze the pcap file.
    """
    connections = {} # Key: canonical_tuple, Value: TCPConnection object
    global_start_time = None
    
    try:
        with open(filename, 'rb') as f:
            
            # 1. Read pcap Global Header (24 bytes)
            global_header = f.read(24)
            if len(global_header) < 24:
                print(f"Error: File '{filename}' is not a valid pcap file.", file=sys.stderr)
                return

            # Determine endianness from magic number
            magic_num, = struct.unpack('<I', global_header[0:4])
            if magic_num == 0xa1b2c3d4:
                endian = '<' # Little-endian
            elif magic_num == 0xd4c3b2a1:
                endian = '>' # Big-endian
            else:
                print(f"Error: Unknown or unsupported pcap magic number: {magic_num:x}", file=sys.stderr)
                return

            # 2. Start Packet Reading Loop
            while True:
                
                # 3. Read pcap Packet Header (16 bytes)
                pkt_header_data = f.read(16)
                if not pkt_header_data:
                    break # End of file
                if len(pkt_header_data) < 16:
                    break # Truncated file

                ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + 'IIII', pkt_header_data)
                
                timestamp = ts_sec + ts_usec / 1_000_000.0
                if global_start_time is None:
                    global_start_time = timestamp
                
                relative_time = timestamp - global_start_time

                # 4. Read Packet Data (capt_len bytes)
                packet_data = f.read(incl_len)
                if len(packet_data) < incl_len:
                    break # Truncated file
                
                # 5. Parse Ethernet II Header (14 bytes)
                if len(packet_data) < 14:
                    continue # Packet too short
                
                # Network byte order '!'
                ethertype, = struct.unpack('!H', packet_data[12:14]) 
                
                if ethertype != 0x0800:
                    continue # Not IPv4

                # 6. Parse IPv4 Header (starts at byte 14)
                ip_header_start = 14
                if len(packet_data) < ip_header_start + 20:
                    continue # Packet too short for basic IP header
                
                ip_first_byte = packet_data[ip_header_start]
                ip_ihl = (ip_first_byte & 0x0F) * 4 # IP Header Length in bytes
                
                ip_protocol, = struct.unpack('!B', packet_data[ip_header_start + 9:ip_header_start + 10])
                
                if ip_protocol != 6:
                    continue # Not TCP

                ip_total_len, = struct.unpack('!H', packet_data[ip_header_start + 2:ip_header_start + 4])
                
                src_ip_raw = packet_data[ip_header_start + 12:ip_header_start + 16]
                dest_ip_raw = packet_data[ip_header_start + 16:ip_header_start + 20]
                
                src_ip_str = format_ip(src_ip_raw)
                dest_ip_str = format_ip(dest_ip_raw)

                # 7. Parse TCP Header (starts at byte 14 + ip_ihl)
                tcp_header_start = 14 + ip_ihl
                if len(packet_data) < tcp_header_start + 20:
                    continue # Packet too short for basic TCP header

                tcp_header_data = packet_data[tcp_header_start:]
                
                src_port, dest_port = struct.unpack('!HH', tcp_header_data[0:4])
                seq_num, ack_num = struct.unpack('!II', tcp_header_data[4:12])
                
                data_offset_byte = tcp_header_data[12]
                tcp_header_len = ((data_offset_byte & 0xF0) >> 4) * 4
                
                flags_byte = tcp_header_data[13]
                
                # Extract flags
                is_fin = (flags_byte & 0x01) != 0
                is_syn = (flags_byte & 0x02) != 0
                is_rst = (flags_byte & 0x04) != 0
                is_ack = (flags_byte & 0x10) != 0
                
                window_size, = struct.unpack('!H', tcp_header_data[14:16])
                
                # 8. Calculate Data Length
                data_len = ip_total_len - ip_ihl - tcp_header_len

                # 9. Find or Create Connection
                key_part1 = (src_ip_str, src_port)
                key_part2 = (dest_ip_str, dest_port)
                # Create a canonical (sorted) key to uniquely ID the connection
                conn_key = tuple(sorted((key_part1, key_part2)))

                if conn_key not in connections:
                    connections[conn_key] = TCPConnection(src_ip_str, src_port, dest_ip_str, dest_port, relative_time, is_syn)
                
                conn = connections[conn_key]

                # 10. Update Connection State
                # Check if this packet is from the original source
                is_from_src = (src_ip_str == conn.src_ip and src_port == conn.src_port)
                
                conn.update_state(is_from_src, data_len, is_syn, is_fin, is_rst, relative_time)
                
                conn.window_sizes.append(window_size)
                
                # Store packet info for RTT calculation
                conn.packets.append((relative_time, is_from_src, seq_num, ack_num, data_len, is_syn, is_fin, is_ack))
                
    except FileNotFoundError:
        print(f"Error: File not found at '{filename}'", file=sys.stderr)
        return
    except Exception as e:
        print(f"An error occurred: {e}", file=sys.stderr)
        return

    # --- 11. Post-Processing and Statistics Calculation ---
    
    total_reset_conns = 0
    total_open_conns = 0
    total_pre_established_conns = 0
    
    complete_connections = []
    all_rtt_samples = []
    all_durations = []
    all_packet_counts = []
    all_window_sizes = []

    for conn in connections.values():
        conn.finalize_status()
        
        if conn.rst_count > 0:
            total_reset_conns += 1
            
        if not conn.first_packet_is_syn:
            total_pre_established_conns += 1
        
        # --- Check for "still open" ---
        # If a TCP connect has no data segment after FIN, we consider it closed. Otherwise, we consider it open.
        # Implies two open states:
        # 1. No FIN was ever sent (and not RST)
        # 2. A FIN was sent, but data was sent *after* the last FIN.
        # Any connection with an RST is considered closed/reset, not open.
        
        is_open = False
        if conn.rst_count == 0:
            if conn.fin_count == 0:
                # Case 1: No FIN, no RST -> Open
                is_open = True
            else:
                # Case 2: Has FIN. Check for data after FIN.
                if conn.last_data_time is not None and conn.end_time is not None:
                    if conn.last_data_time > conn.end_time:
                        is_open = True
                # If it has a FIN, but no data after FIN, is_open remains False (it's "closed" per the rule)
        
        if is_open:
            total_open_conns += 1

        if conn.is_complete:
            conn.calculate_rtt()
            complete_connections.append(conn)
            
            # Gather stats for Part D
            all_durations.append(conn.end_time - conn.start_time)
            all_rtt_samples.extend(conn.rtt_samples)
            all_packet_counts.append(conn.packets_src_to_dest + conn.packets_dest_to_src)
            all_window_sizes.extend(conn.window_sizes) # Q&A: window sizes from *both* sides


    # --- 12. Print Formatted Output ---
    
    print("A) Total number of connections:", len(connections))
    print("\nB) Connections' details:")
    
    for i, conn in enumerate(connections.values()):
        print(f"Connection {i+1}:")
        print(f"Source Address: {conn.src_ip}")
        print(f"Destination address: {conn.dest_ip}")
        print(f"Source Port: {conn.src_port}")
        print(f"Destination Port: {conn.dest_port}")
        print(f"Status: {conn.status}")
        
        if conn.is_complete:
            duration = conn.end_time - conn.start_time
            print(f"Start time: {conn.start_time:.6f} s")
            print(f"End Time: {conn.end_time:.6f} s")
            print(f"Duration: {duration:.6f} s")
            print(f"Number of packets sent from Source to Destination: {conn.packets_src_to_dest}")
            print(f"Number of packets sent from Destination to Source: {conn.packets_dest_to_src}")
            print(f"Total number of packets: {conn.packets_src_to_dest + conn.packets_dest_to_src}")
            print(f"Number of data bytes sent from Source to Destination: {conn.data_bytes_src_to_dest}")
            print(f"Number of data bytes sent from Destination to Source: {conn.data_bytes_dest_to_src}")
            print(f"Total number of data bytes: {conn.data_bytes_src_to_dest + conn.data_bytes_dest_to_src}")
        
        print("END")
        print("+++++++++++++++++++++++++++++++++")

    print("\nC) General")
    print(f"The total number of complete TCP connections: {len(complete_connections)}")
    print(f"The number of reset TCP connections: {total_reset_conns}")
    print(f"The number of TCP connections that were still open when the trace capture ended: {total_open_conns}")
    print(f"The number of TCP connections established before the capture started: {total_pre_established_conns}")

    print("\nD) Complete TCP connections:")
    
    min_dur, mean_dur, max_dur = get_stats(all_durations)
    print(f"Minimum time duration: {min_dur:.6f} s")
    print(f"Mean time duration: {mean_dur:.6f} s")
    print(f"Maximum time duration: {max_dur:.6f} s")

    min_rtt, mean_rtt, max_rtt = get_stats(all_rtt_samples)
    print(f"Minimum RTT value: {min_rtt:.6f} s")
    print(f"Mean RTT value: {mean_rtt:.6f} s")
    print(f"Maximum RTT value: {max_rtt:.6f} s")

    min_pkt, mean_pkt, max_pkt = get_stats(all_packet_counts)
    print(f"Minimum number of packets including both send/received: {int(min_pkt)}")
    print(f"Mean number of packets including both send/received: {mean_pkt:.6f}")
    print(f"Maximum number of packets including both send/received: {int(max_pkt)}")

    min_win, mean_win, max_win = get_stats(all_window_sizes)
    print(f"Minimum receive window size including both send/received: {int(min_win)} bytes")
    print(f"Mean receive window size including both send/received: {mean_win:.6f} bytes")
    print(f"Maximum receive window size including both send/received: {int(max_win)} bytes")


# --- Script Entry Point ---

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 tcp_analyzer.py <trace_file.cap>", file=sys.stderr)
        sys.exit(1)
        
    pcap_filename = sys.argv[1]
    parse_pcap_file(pcap_filename)

