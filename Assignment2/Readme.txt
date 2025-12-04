CSc 361: TCP Traffic Analyzer
Name: Manraj Minhas
V-Number: V00998047

=======================
This project is my submission for CSc 361 (Assignment 2).

The main script, tcp_analyzer.py, is designed to read a .cap (pcap) network trace file and analyze all the TCP connections it contains.

As required by the assignment, this script is built using only standard Python 3 libraries (like sys, struct, and collections). No external libraries like scapy were used.

What it Does:

Parse the pcap file packet by packet.

Identify all unique TCP connections.

Track the state (SYN/FIN/RST counts) for each connection.

Calculate stats for complete connections (like duration, data sent, RTT, etc.).

Print a final report in the format specified by the assignment.

=======================
How to Run

Open your terminal:
Navigate to the directory where tcp_analyzer.py is saved.

Run the script:
Pass the .cap file as an argument:
python3 tcp_analyzer.py <path_to_your_file.cap>

Example:
python3 tcp_analyzer.py sample-capture-file.cap

The analysis will be printed directly to your terminal.