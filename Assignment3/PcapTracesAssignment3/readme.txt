CSc 361 Assignment 3
Name: Manraj Minhas
Student ID: V00998047

-------------------------------------------------------------------------
HOW TO RUN
-------------------------------------------------------------------------
You just need Python 3. No external libraries are required.

Run the script from the terminal and list the pcap files you want to 
analyze as arguments.

Generic Command:
    python3 ip_analyzer.py <trace_file1> <trace_file2> ...

-------------------------------------------------------------------------
EXECUTION EXAMPLES
-------------------------------------------------------------------------
Here are the exact commands to generate the data for the assignment:

1. For Group 1 (Linux/UDP traces):
   python3 ip_analyzer.py group1-trace1.pcap group1-trace2.pcap group1-trace3.pcap group1-trace4.pcap group1-trace5.pcap

2. For Group 2 (Windows/ICMP traces):
   python3 ip_analyzer.py group2-trace1.pcap group2-trace2.pcap group2-trace3.pcap group2-trace4.pcap group2-trace5.pcap

3. For the standalone Windows traces:
   python3 ip_analyzer.py win_trace1.pcap win_trace2.pcap

-------------------------------------------------------------------------
QUICK NOTES
-------------------------------------------------------------------------
- Routers are sorted by TTL (hop count) so they appear in the correct 
  physical order.
- If you see negative RTTs, that is due to timestamp glitches in the 
  provided pcap files, not the code logic.